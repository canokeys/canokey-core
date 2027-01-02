#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Verify retained applet state across USB session yields."""
import argparse
import hashlib
import json
from pathlib import Path

from fido2 import cbor
from fido2.ctap2.pin import PinProtocolV2

from auth_response import ROOT, Usb
from wire_replay import digest
from card_test import fields, tlv
from piv_normal import Piv, KEY, aes
import piv_sm2 as sm2


def authorization(wire, check):
    """Card commands keep HID authorization. FIDO use over APDU replaces it."""
    protocol, pin = PinProtocolV2(), b'12345678'
    chuid = bytes.fromhex('00cb3fff055c035fc10200')
    select_piv = bytes.fromhex('00a4040005a000000308')
    select_oath = bytes.fromhex('00a4040007a0000005272101')
    select_fido = bytes.fromhex('00a4040008f043414e4f464944')
    get_agreement = b'\x06' + cbor.encode({1: 2, 2: 2})
    fido_agreement = bytes([0x80, 0x10, 0, 0, len(get_agreement)]) + get_agreement + b'\0'
    unrelated = dict(read=[select_piv, chuid], switch=[select_oath], probe=[select_fido, select_piv])
    foreign = dict(fido=[select_fido, fido_agreement])

    def ctap(command, parameters):
        tag, reply = wire.hid(0x90, bytes([command]) + cbor.encode(parameters))
        assert tag == 0x90, (tag, reply)
        return reply[0], cbor.decode(reply[1:]) if len(reply) > 1 else None

    def agree():
        status, reply = ctap(6, {1: 2, 2: 2})
        assert status == 0, status
        return protocol.encapsulate(reply[1])

    def send(apdus):
        for apdu in apdus:
            wire.transmit(apdu)

    def retries():
        return ctap(6, {2: 1})[1][3]

    def token(disturb=()):
        public, shared = agree()
        send(disturb)
        proof = protocol.encrypt(shared, hashlib.sha256(pin).digest()[:16])
        status, reply = ctap(6, {1: 2, 2: 9, 3: public, 6: proof, 9: 4})
        return status, protocol.decrypt(shared, reply[2]) if status == 0 else None

    def use(value):
        return ctap(0x0a, {1: 1, 3: 2, 4: protocol.authenticate(value, b'\x01')})[0]

    # An unfinished upload must not block card writes or resume after them.
    fragment = bytes(20)
    check('blob-start', ctap(0x0c, {2: fragment, 3: 0, 4: 40})[0], 0)
    piv = Piv(wire)
    piv.select()
    piv.auth()
    piv.cmd('blob-card-write', 0xdb, 0x3f, 0xff,
            tlv(0x5c, bytes.fromhex('5fc105')) + tlv(0x53, b'after upload'), le=None)
    check('blob-resume-rejected', ctap(0x0c, {2: fragment, 3: 20})[0], 0x04)

    public, shared = agree()
    encrypted = protocol.encrypt(shared, pin.ljust(64, b'\0'))
    status, _ = ctap(6, {1: 2, 2: 3, 3: public,
                         4: protocol.authenticate(shared, encrypted), 5: encrypted})
    check('pin-set', status, 0)
    for label, apdus in unrelated.items():
        status, value = token(apdus)
        check(label + '-before-token', (status, retries()), (0, 8))
        send(apdus)
        check(label + '-before-use', use(value), 0)
    for label, apdus in foreign.items():
        # The lost agreement is rejected without charging the correct PIN.
        check(label + '-before-token', (token(apdus)[0], retries()), (0x33, 8))
        status, value = token()
        check(label + '-recovers', status, 0)
        send(apdus)
        check(label + '-before-use', use(value), 0x33)


def suite(wire, entry):
    piv = Piv(wire)
    cases = entry["cases"] = []
    entry["applet_checks"] = piv.report

    def check(label, actual, expected):
        entry = dict(case=label, passed=actual == expected,
                     actual=repr(actual), expected=repr(expected))
        cases.append(entry)
        assert entry['passed'], entry

    def control(label, command, payload):
        check(label, wire.hid(command, payload),
              (command, payload if command == 0x81 else b''))

    def get_info(label):
        tag, payload = wire.hid(0x90, b'\x04')
        check(label + '-status', (tag, payload[:1]), (0x90, b'\0'))
        info = cbor.decode(payload[1:])
        check(label + '-capacity', info[5], 1296)

    def reject_msg(label):
        check(label, wire.hid(0x83, bytes.fromhex('00030000000000')),
              (0xbf, b'\x01'))

    def busy(label, command, body, staged=False):
        check(label, wire.hid(command, body, staged), (0xbf, b'\x06'))

    piv.select()
    piv.verify()
    for label, operation in [('idle-getinfo', get_info), ('idle-msg-rejected', reject_msg)]:
        operation(label)
        piv.cmd(label + '-pin-survives', 0x20, 0, 0x80, le=None)
    # Both authentication modes keep their challenge outside shared scratch.
    for mutual in (False, True):
        label = 'mutual' if mutual else 'external'
        tag = 0x80 if mutual else 0x81
        reply = piv.cmd(label + '-challenge', 0x87, 0x0a, 0x9b, tlv(0x7c, tlv(tag, b'')))
        challenge = fields(fields(reply)[0x7c])[tag]
        check(label + '-challenge-size', len(challenge), 16)
        control(label + '-ping', 0x81, b'preserve challenge')
        get_info(label + '-getinfo')
        reject_msg(label + '-msg-rejected')
        if mutual:
            host = bytes(range(16))
            response = piv.cmd(label + '-proof', 0x87, 0x0a, 0x9b,
                               tlv(0x7c, tlv(0x80, aes(KEY, challenge, True)) + tlv(0x81, host)))
            check(label + '-verified', response, tlv(0x7c, tlv(0x82, aes(KEY, host))))
        else:
            response = piv.cmd(label + '-proof', 0x87, 0x0a, 0x9b,
                               tlv(0x7c, tlv(0x82, aes(KEY, challenge))), le=None)
            check(label + '-verified', response, b'')
    piv.cmd('sm2-import', 0xfe, 0x54, 0x9a, tlv(6, sm2.V_DA), le=None)
    piv.verify()
    start = tlv(0x7c, tlv(0x82, b''))
    peer = tlv(0x86, b'\x04' + sm2.V_PB) + tlv(0x87, b'\x04' + sm2.V_EB)
    finish = tlv(0x7c, tlv(0x82, b'') + tlv(0x85, peer))
    for own in (None, b'card retained identity'):
        label = 'sm2-custom' if own else 'sm2-default'
        initial = piv.cmd(label + '-start', 0x87, 0x54, 0x9a,
                          tlv(0x7c, (tlv(0x80, own) if own else b'') + tlv(0x82, b'')))
        ephemeral = fields(fields(initial)[0x7c])[0x82]
        check(label + '-ephemeral-size', (len(ephemeral), ephemeral[:1]), (65, b'\x04'))
        for length in (0, 57, 58, 192):
            control(label + '-ping-' + str(length), 0x81, bytes(range(length)))
        for length in (0, 58, 192):
            control(label + '-wink-' + str(length), 0x88, bytes(range(length)))
        busy(label + '-getinfo-busy', 0x90, b'\x04')
        reject_msg(label + '-msg-rejected')
        check(label + '-empty-cbor', wire.hid(0x90, b''), (0xbf, b'\x03'))
        check(label + '-short-msg', wire.hid(0x83, bytes(6)), (0xbf, b'\x01'))
        busy(label + '-staged-ping-busy', 0x81, bytes(193), True)
        busy(label + '-staged-cbor-busy', 0x90, b'\x04' + bytes(192), True)
        reply = piv.cmd(label + '-finish', 0x87, 0x54, 0x9a, finish)
        expected = sm2.key_exchange_full(
            1, sm2.ID_DEFAULT, own or sm2.ID_DEFAULT, sm2.V_DB, sm2.V_PB,
            sm2.V_RB, sm2.V_EB, sm2.V_PA, ephemeral[1:], 16)[0]
        check(label + '-independent-key', fields(fields(reply)[0x7c]), {0x82: expected})
        get_info(label + '-released')
        piv.cmd(label + '-pin-survives', 0x20, 0, 0x80, le=None)
    # Same-owner interruption must release the guard as well as erase scratch.
    for interruption in ('verify', 'select', 'failure'):
        piv.cmd(interruption + '-start', 0x87, 0x54, 0x9a, start)
        busy(interruption + '-busy', 0x90, b'\x04')
        if interruption == 'verify':
            piv.verify()
        elif interruption == 'select':
            piv.select()
        else:
            piv.cmd('invalid-sm2-peer', 0x87, 0x54, 0x9a,
                    tlv(0x7c, tlv(0x82, b'') + tlv(0x85, b'\x04' + sm2.V_PB)), status=0x6a80)
        get_info(interruption + '-released')
        # Recovery must execute a fresh responder, independently checked.
        reply = fields(fields(piv.cmd(interruption + '-recover', 0x87, 0x54, 0x9a, finish))[0x7c])
        expected = sm2.key_exchange_full(0, sm2.ID_DEFAULT, sm2.ID_DEFAULT,
            sm2.V_DB, sm2.V_PB, sm2.V_RB, sm2.V_EB, sm2.V_PA, reply[0x82][1:], 16)[0]
        check(interruption + '-independent-key', reply[0x85], expected)
    # Input chains and response leases protect the same shared workspace for
    # PIV and OpenPGP; verify actual stored bytes after a refused native borrow.
    piv.auth()
    value = bytes(range(256)) + b'certificate suffix'
    body = tlv(0x5c, bytes.fromhex('5fc105')) + tlv(0x53, value)
    piv.raw('piv-put-start', 0xdb, 0x3f, 0xff, body[:100], cla=0x10)
    busy('piv-put-chain-busy', 0x90, b'\x04')
    piv.raw('piv-put-finish', 0xdb, 0x3f, 0xff, body[100:])
    first = piv.raw('piv-object-first', 0xcb, 0x3f, 0xff,
                    tlv(0x5c, bytes.fromhex('5fc105')), le=1, status=0x61ff)
    control('piv-object-response-ping', 0x81, b'preserve object cursor')
    busy('piv-object-response-busy', 0x90, b'\x04')
    rest = piv.cmd('piv-object-rest', 0xc0)
    check('piv-object-bytes', first + rest, tlv(0x53, value))
    get_info('piv-object-released')

    pgp = Piv(wire)
    pgp.cmd('openpgp-select', 0xa4, 4, data=bytes.fromhex('d27600012401'))
    pgp.cmd('openpgp-admin', 0x20, 0, 0x83, b'12345678', le=None)
    pgp.raw('openpgp-cert-start', 0xda, 0x7f, 0x21, value[:100], cla=0x10)
    busy('openpgp-cert-chain-busy', 0x90, b'\x04')
    pgp.raw('openpgp-cert-finish', 0xda, 0x7f, 0x21, value[100:])
    first = pgp.raw('openpgp-cert-first', 0xca, 0x7f, 0x21, le=1, status=0x61ff)
    control('openpgp-cert-response-ping', 0x81, b'preserve certificate cursor')
    busy('openpgp-cert-response-busy', 0x90, b'\x04')
    rest = pgp.cmd('openpgp-cert-rest', 0xc0)
    check('openpgp-cert-bytes', first + rest, value)
    get_info('openpgp-cert-released')
    pgp.cmd('openpgp-admin-survives', 0x20, 0, 0x83, le=None)
    authorization(wire, check)
    piv.report['passed'] = True
    pgp.report['passed'] = True
    entry['openpgp_checks'] = pgp.report
    return cases, piv.report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rust-runner', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    runner = args.rust_runner.resolve()
    report = dict(schema=1, scope='Retained applet scratch and USB borrowing; independent assertions, not byte equality',
                  fixtures=[dict(path=str(p.relative_to(ROOT)), sha256=digest(p)) for p in (
                      Path(__file__), ROOT / 'tests/support/auth_response.py',
                      ROOT / 'tests/support/large_blob_vectors.py',
                      ROOT / 'tests/integration/piv_sm2.py')], results=[])
    try:
        for kind in ('ccid', 'webusb'):
            wire = Usb(runner, kind)
            entry = dict(transport=kind, runner=str(runner), runner_sha256=digest(runner), passed=False)
            report['results'].append(entry)
            try:
                suite(wire, entry)
                entry['passed'] = True
            except Exception as error:
                entry['error'] = repr(error)
                raise
            finally:
                try:
                    wire.close()
                finally:
                    entry.update(trace=wire.trace, apdus=wire.apdus,
                                 diagnostics=wire.diagnostics, stderr=wire.stderr)
    finally:
        args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({r['transport']: len(r['cases']) for r in report['results']}))


if __name__ == '__main__':
    main()
