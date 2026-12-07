#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""CTAP host end-to-end checks with independent python-fido2 verification.

Uses the production Rust applet and C crypto adapters through the host APDU card.
The host fixture supplies fresh touches and in-memory durable records.
"""
import argparse
import hashlib
import json
import piv_sm2 as sm2
from fido2 import cbor
from fido2.ctap2.base import AuthenticatorData
from fido2.ctap2.pin import PinProtocolV1, PinProtocolV2
from card_test import Card, connection
from ctap_fixture import provision, verify_credential, padded_request, AAGUID


def run(wire):
    card = Card(wire)
    verify_attestation = provision(card)
    def select():
        assert card.cmd("select", 0xa4, 4, data=bytes.fromhex("f043414e4f464944")) == b"FIDO_2_0"
    def call(command, parameters=None, status=0, raw=None):
        data = bytes([command]) + (raw if raw is not None else cbor.encode(parameters) if parameters is not None else b"")
        answer = card.cmd(f"CTAP {command:02x}", 0x10, data=data, cla=0x80)
        assert answer[0] == status, (command, answer.hex(), status)
        decoded = cbor.decode(answer[1:]) if len(answer) > 1 else {}
        if command in (4, 0x0a) and len(answer) > 1:
            assert cbor.encode(decoded) == answer[1:], "CTAP discovery/management must be canonical and complete"
        return decoded
    select()
    for unsupported in (9, 0x40, 0xff):
        call(unsupported, status=0xf1)
    call(13, status=0xf1)
    info = call(4)
    assert info[3] == AAGUID
    assert info[5] == 1296
    assert "FIDO_2_3" in info[1]
    assert {"minPinLength", "thirdPartyPayment"} <= set(info[2])
    assert info[4] == {"rk": True, "alwaysUv": False,
                       "credMgmt": True, "authnrCfg": True, "clientPin": False,
                       "largeBlobs": True, "pinUvAuthToken": True,
                       "setMinPINLength": True, "makeCredUvNotRqd": True}
    assert info[4]["credMgmt"] and info[4]["largeBlobs"] and info[11] == 4096
    # No-PIN policy changes must update advertised protocols and survive reset.
    assert info[4]["clientPin"] is False and info[4]["alwaysUv"] is False
    assert info[1] == ["FIDO_2_0", "FIDO_2_1", "FIDO_2_3"]
    call(13, {1: 2})
    enabled = call(4)
    assert enabled[4]["alwaysUv"] is True and enabled[1] == info[1]
    assert enabled[4]["makeCredUvNotRqd"] is False
    assert 12 not in info and 12 not in enabled
    wire.command("RESET")
    select()
    assert call(4) == enabled
    call(13, {1: 2})
    assert call(4) == info
    rp = "example.com"
    client_hash = hashlib.sha256(b"registration challenge").digest()
    assertion_hash = hashlib.sha256(b"authentication challenge").digest()
    user = {"id": b"user", "name": "user@example.com", "displayName": "Example"}
    def check_pin_probe(pin_set):
        make = {1: client_hash, 2: {"id": rp}, 3: user,
                4: [{"type": "public-key", "alg": -7}]}
        for command, request, auth_field, protocol_field in [
                (1, make, 8, 9), (2, {1: rp, 2: assertion_hash}, 6, 7)]:
            for protocol in ({}, {protocol_field: 1}, {protocol_field: 2}):
                call(command, request | {auth_field: b""} | protocol,
                     0x31 if pin_set else 0x35)
            call(command, request | {auth_field: b"x"}, 0x14)
            if pin_set:
                for version, length in [(1, 1), (1, 32), (2, 16)]:
                    call(command, request | {auth_field: bytes(length), protocol_field: version}, 0x33)
    check_pin_probe(False)
    make_options = {1: client_hash, 2: {"id": rp}, 3: user,
                    4: [{"type": "public-key", "alg": -7}]}
    large_make = make_options | {6: {"credBlob": b"b" * 32}}
    for size in (1023, 1024, 1025, 1295, 1296):
        raw = padded_request(1, large_make, size)
        result = call(1, raw=raw[1:])
        verify_attestation(result, client_hash)
        assert AuthenticatorData(result[2]).extensions == {"credBlob": False}
    card.cmd("oversized logical request", 0x10, cla=0x80,
             data=padded_request(1, large_make, 1297), status=0x6700)
    assert call(4) == info
    for field in ("name", "icon"):
        for value in (8, b"bytes", False, {}):
            call(1, make_options | {2: {"id": rp, field: value}}, 0x11)
    metadata = call(1, make_options | {2: {"id": rp, "name": "", "icon": "https://example.com/icon"}})
    verify_attestation(metadata, client_hash)
    call(1, make_options | {7: {"up": False}}, 0x2c)
    present = call(1, make_options | {7: {"up": True}})
    verify_attestation(present, client_hash)
    assert AuthenticatorData(present[2]).is_user_present()
    for value in (False, True):
        call(2, {1: rp, 2: assertion_hash, 5: {"rk": value}}, 0x2b)
    credentials = []
    for algorithm in [-7, -8, -35, -53, -49, -48, -50]:
        request = {1: client_hash, 2: {"id": rp, "name": "Example"}, 3: user,
                   4: [{"type": "public-key", "alg": -999}, {"type": "public-key", "alg": algorithm}]}
        result = call(1, request)
        assert result[1] == "packed" and result[3]["alg"] == -7
        auth = AuthenticatorData(result[2])
        assert auth.rp_id_hash == hashlib.sha256(rp.encode()).digest() and auth.is_user_present()
        key = auth.credential_data.public_key
        verify_attestation(result, client_hash)
        descriptor = {"id": auth.credential_data.credential_id, "type": "public-key"}
        assert len(descriptor["id"]) == 34
        answer = call(2, {1: rp, 2: assertion_hash, 3: [descriptor]})
        verify_credential(key, answer[2] + assertion_hash, answer[3])
        assert answer[1] == descriptor and AuthenticatorData(answer[2]).counter > auth.counter
        call(2, {1: "other.example", 2: assertion_hash, 3: [descriptor]}, 0x2e)
        corrupt = dict(descriptor, id=bytes([descriptor["id"][0] ^ 1]) + descriptor["id"][1:])
        call(2, {1: rp, 2: assertion_hash, 3: [corrupt]}, 0x2e)
        call(1, request | {5: [descriptor]}, 0x19)
        credentials.append((descriptor, key))
    assert wire.command("SIZE 78") == (32).to_bytes(4, "big")
    assert wire.command("SIZE 79") == (4).to_bytes(4, "big")
    wire.command("RESET")
    select()
    for algorithm in (-53, -35):
        descriptor, key = next(item for item in credentials if item[1][3] == algorithm)
        answer = call(2, {1: rp, 2: assertion_hash, 3: [descriptor], 5: {"up": False}})
        verify_credential(key, answer[2] + assertion_hash, answer[3])
        assert not AuthenticatorData(answer[2]).is_user_present()

    # Rust loads the master for each operation; failures must never use an old
    # derived key, replace malformed storage, or publish a partial response.
    master = wire.command("RECORD 78")
    assert len(master) == 34 and master[-2:] == b"\x90\x00"
    assertion = {1: rp, 2: assertion_hash, 3: [descriptor]}
    registration = {1: client_hash, 2: {"id": rp}, 3: user,
                    4: [{"type": "public-key", "alg": -7}]}
    for command, parameters in [(2, assertion), (1, registration)]:
        wire.command("FAIL_READ 78")
        call(command, parameters, 0x7f)
        card.cmd("no response after master read failure", 0xc0, status=0x6986)
        assert wire.command("RECORD 78") == master
    # A short record is a persistent failure, not a request to generate a key.
    wire.command(f"RECORD 78 {master[:1].hex()}")
    for command, parameters in [(2, assertion), (2, assertion), (1, registration)]:
        call(command, parameters, 0x7f)
        assert wire.command("RECORD 78") == master[:1] + b"\x90\x00"
    wire.command("REMOVE 78")
    call(2, assertion, 0x2e)
    assert wire.command("SIZE 78") == bytes.fromhex("ffffffff")
    wire.command(f"RECORD 78 {master[:-2].hex()}")
    answer = call(2, assertion)
    key.verify(answer[2] + assertion_hash, answer[3])
    verify_attestation(call(1, registration), client_hash)

    resident_keys = {}
    for identity in [b"first", b"second"]:
        result = call(1, {1: client_hash, 2: {"id": rp}, 3: user | {"id": identity},
                          4: [{"type": "public-key", "alg": -7}], 7: {"rk": True}})
        auth = AuthenticatorData(result[2])
        resident_keys[auth.credential_data.credential_id] = auth.credential_data.public_key
    first = call(2, {1: rp, 2: assertion_hash})
    assert first[5] == 2 and first[4] == {"id": b"second"}
    resident_keys[first[1]["id"]].verify(first[2] + assertion_hash, first[3])
    second = call(8)
    assert 5 not in second and second[4] == {"id": b"first"}
    resident_keys[second[1]["id"]].verify(second[2] + assertion_hash, second[3])
    call(8, status=0x30)
    unknown = dict(first[1], id=bytes([first[1]["id"][0] ^ 1]) + first[1]["id"][1:])
    allowed = call(2, {1: rp, 2: assertion_hash, 3: [unknown, second[1]]})
    assert allowed[1] == second[1]
    resident_keys[allowed[1]["id"]].verify(allowed[2] + assertion_hash, allowed[3])
    call(2, {1: rp, 2: assertion_hash})
    call(4)
    call(8, status=0x30) # any intervening command invalidates enumeration
    call(2, {1: rp, 2: assertion_hash})
    card.cmd("deselect FIDO", 0xa4, 4, data=bytes.fromhex("f000000000"))
    select()
    call(8, status=0x30)
    old = second[1]
    replacement = {1: client_hash, 2: {"id": rp}, 3: {"id": b"first"},
                   4: [{"type": "public-key", "alg": -8}], 7: {"rk": True}}
    wire.command("FAIL_WRITE 80")
    call(1, replacement, 0x7f)
    wire.command("RESET")
    select()
    retained = call(2, {1: rp, 2: assertion_hash, 3: [old]})
    resident_keys[old["id"]].verify(retained[2] + assertion_hash, retained[3])
    assert call(4)[20] == 98
    call(1, replacement)
    call(2, {1: rp, 2: assertion_hash, 3: [old]}, 0x2e)
    group = wire.command("RECORD 80")[:-2]
    assert group[:4] == b"CTG1" and int.from_bytes(group[4:6], "big") < 120
    assert wire.command("SIZE 82") == bytes.fromhex("ffffffff")

    request = {1: client_hash, 2: {"id": "blob.example"}, 3: user,
               4: [{"type": "public-key", "alg": -7}], 6: {"largeBlobKey": True, "credBlob": b"stored blob"}}
    call(1, request, 0x2c)
    result = call(1, request | {7: {"rk": True}})
    assert AuthenticatorData(result[2]).extensions == {"credBlob": True}
    blob_key = result[5]
    assert len(blob_key) == 32
    blob_auth = AuthenticatorData(result[2])
    blob_descriptor = {"id": blob_auth.credential_data.credential_id, "type": "public-key"}
    assertion = {1: "blob.example", 2: assertion_hash, 3: [blob_descriptor]}
    for command, params, extensions in [(1, request | {7: {"rk": True}}, 6), (2, assertion, 4)]:
        call(command, params | {extensions: {"largeBlobKey": False}}, 0x2c)
        for value in (0, -1, b"", "true", [], {}):
            call(command, params | {extensions: {"largeBlobKey": value}}, 0x11)
    for extra in ({}, {4: {"largeBlobKey": True}}):
        response = call(2, assertion | extra)
        assert response[7] == blob_key
        blob_auth.credential_data.public_key.verify(response[2] + assertion_hash, response[3])
    wire.command("RESET")
    select()
    blob_assertion = call(2, {1: "blob.example", 2: assertion_hash, 4: {"credBlob": True}})
    assert blob_assertion[7] == blob_key
    assert AuthenticatorData(blob_assertion[2]).extensions == {"credBlob": b"stored blob"}
    blob_auth.credential_data.public_key.verify(blob_assertion[2] + assertion_hash, blob_assertion[3])
    for resident, value in [(False, b"small"), (True, b"x" * 33), (True, b"y" * 512)]:
        rejected = call(1, request | {2: {"id": "rejected.example"}, 6: {"credBlob": value}, 7: {"rk": resident}})
        rejected_auth = AuthenticatorData(rejected[2])
        assert rejected_auth.extensions == {"credBlob": False}
        if resident:
            # Oversized input must not persist its truncated 32-byte prefix.
            wire.command("RESET")
            select()
            answer = call(2, {1: "rejected.example", 2: assertion_hash, 4: {"credBlob": True}})
            assert AuthenticatorData(answer[2]).extensions == {"credBlob": b""}
            rejected_auth.credential_data.public_key.verify(answer[2] + assertion_hash, answer[3])


    # Enterprise attestation is unsupported; wrong CBOR types remain distinct.
    registration = {1: client_hash, 2: {"id": rp}, 3: user,
                    4: [{"type": "public-key", "alg": -7}]}
    for enterprise, status in [(1, 2), (2, 2), (3, 2), (-1, 0x11), (True, 0x11)]:
        call(1, registration | {10: enterprise}, status)

    salts = hashlib.sha256(b"salt one").digest() + hashlib.sha256(b"salt two").digest()
    hmac_results = {}
    for protocol, algorithm in [(PinProtocolV1(), -7), (PinProtocolV2(), -49), (PinProtocolV2(), -48)]:
        public, secret = protocol.encapsulate(call(6, {1: protocol.VERSION, 2: 2})[1])
        def hmac_input(value):
            encrypted = protocol.encrypt(secret, value)
            return {1: public, 2: encrypted, 3: protocol.authenticate(secret, encrypted), 4: protocol.VERSION}
        extension = hmac_input(salts)
        for extensions in [{"hmac-secret-mc": extension},
                           {"hmac-secret": False, "hmac-secret-mc": extension}]:
            call(1, registration | {6: extensions}, 0x14)
        result = call(1, {1: client_hash, 2: {"id": rp}, 3: user,
                         4: [{"type": "public-key", "alg": algorithm}],
                         6: {"hmac-secret": True, "hmac-secret-mc": extension}})
        auth = AuthenticatorData(result[2])
        assert auth.extensions["hmac-secret"] is True
        verify_attestation(result, client_hash)
        handle = {"id": auth.credential_data.credential_id, "type": "public-key"}
        expected = protocol.decrypt(secret, auth.extensions["hmac-secret-mc"])
        assert len(expected) == 64 and expected[:32] != expected[32:]
        request = {1: rp, 2: assertion_hash, 3: [handle], 4: {"hmac-secret": extension}}
        for size in (0, 16, 48, 96):
            # Size is plaintext length; protocol 2 also prefixes a 16-byte IV.
            call(2, request | {4: {"hmac-secret": hmac_input(bytes(size))}}, 0x03)
        result = call(2, request)
        assert result[1] == handle
        verify_credential(auth.credential_data.public_key, result[2]+assertion_hash, result[3])
        assert protocol.decrypt(secret, AuthenticatorData(result[2]).extensions["hmac-secret"]) == expected
        single = call(2, request | {4: {"hmac-secret": hmac_input(salts[:32])}})
        assert protocol.decrypt(secret, AuthenticatorData(single[2]).extensions["hmac-secret"]) == expected[:32]
        silent = AuthenticatorData(call(2, request | {5: {"up": False}})[2])
        assert not silent.is_user_present() and not silent.is_user_verified()
        assert protocol.decrypt(secret, silent.extensions["hmac-secret"]) == expected
        call(2, request | {4: {"hmac-secret": extension | {3: bytes(len(extension[3]))}}}, 0x33)
        call(2, request | {4: {"hmac-secret": extension | {1: public | {-2: bytes(32), -3: bytes(32)}}}}, 2)
        # The extension keeps prepared salts/keys across getNextAssertion only.
        first = call(2, {1: rp, 2: assertion_hash, 4: {"hmac-secret": extension}, 5: {"up": False}})
        second = call(8)
        assert len(protocol.decrypt(secret, AuthenticatorData(second[2]).extensions["hmac-secret"])) == 64
        for answer in [first, second]:
            flags = AuthenticatorData(answer[2])
            assert not flags.is_user_present() and not flags.is_user_verified()
            direct = call(2, {1: rp, 2: assertion_hash, 3: [answer[1]], 4: {"hmac-secret": extension}})
            assert protocol.decrypt(secret, AuthenticatorData(direct[2]).extensions["hmac-secret"]) == protocol.decrypt(secret, AuthenticatorData(answer[2]).extensions["hmac-secret"])
        # Parse errors also terminate discovery and its prepared HMAC state.
        call(2, {1: rp, 2: assertion_hash, 4: {"hmac-secret": extension}})
        call(8, raw=b"\x00", status=0x03)
        call(8, status=0x30)
        plain = call(2, {1: rp, 2: assertion_hash})
        following = call(8)
        for answer in [plain, following]:
            assert "hmac-secret" not in (AuthenticatorData(answer[2]).extensions or {})
        # Cross-protocol and reset stability on one of the original credentials.
        stable = call(2, {1: rp, 2: assertion_hash, 3: [descriptor], 4: {"hmac-secret": extension}})
        hmac_results[protocol.VERSION] = protocol.decrypt(secret, AuthenticatorData(stable[2]).extensions["hmac-secret"])
        # A read failure while signing the next credential must clear the same
        # state; it must not leave a resumable cursor or stale HMAC output.
        call(2, {1: rp, 2: assertion_hash, 4: {"hmac-secret": extension}})
        wire.command("FAIL_READ 78")
        call(8, status=0x7f)
        call(8, status=0x30)
        call(2, {1: rp, 2: assertion_hash, 3: [descriptor],
                 4: {"hmac-secret": extension}}, status=0x33)
        wire.command("RESET")
        select()
    assert hmac_results[1] == hmac_results[2]

    # A nonresident payment credential reports the flag only on assertion.
    payment = call(1, {1: client_hash, 2: {"id": "pay.example"}, 3: user,
                       4: [{"type": "public-key", "alg": -7}],
                       6: {"thirdPartyPayment": True}})
    payment_auth = AuthenticatorData(payment[2])
    assert payment_auth.extensions is None
    verify_attestation(payment, client_hash)
    payment_handle = {"id": payment_auth.credential_data.credential_id, "type": "public-key"}
    payment_answer = call(2, {1: "pay.example", 2: assertion_hash, 3: [payment_handle],
                              4: {"thirdPartyPayment": True}})
    assert AuthenticatorData(payment_answer[2]).extensions == {"thirdPartyPayment": True}
    payment_auth.credential_data.public_key.verify(payment_answer[2]+assertion_hash, payment_answer[3])

    pin = b"12345678"
    for protocol in [PinProtocolV1(), PinProtocolV2()]:
        version = protocol.VERSION
        peer = call(6, {1: version, 2: 2})[1]
        public, secret = protocol.encapsulate(peer)
        if version == 1:
            encrypted = protocol.encrypt(secret, pin.ljust(64, b"\0"))
            call(6, {1: version, 2: 3, 3: public, 4: protocol.authenticate(secret, encrypted), 5: encrypted})
        check_pin_probe(True)
        hashed = protocol.encrypt(secret, hashlib.sha256(pin).digest()[:16])
        token = protocol.decrypt(secret, call(6, {1: version, 2: 9, 3: public, 6: hashed, 9: 0x22, 10: rp})[2])
        params = {1: rp, 2: assertion_hash, 3: [descriptor], 6: protocol.authenticate(token, assertion_hash), 7: version}
        call(2, params | {1: "wrong.example"}, 0x33) # token RP mismatch, not credential lookup
        # Silent assertions retain authorization for a later interactive one.
        for _ in range(2):
            silent = call(2, params | {5: {"up": False}})
            key.verify(silent[2] + assertion_hash, silent[3])
            flags = AuthenticatorData(silent[2])
            assert flags.is_user_verified() and not flags.is_user_present()
            call(2, params | {1: "wrong.example", 5: {"up": False}}, 0x33)
        answer = call(2, params)
        key.verify(answer[2] + assertion_hash, answer[3])
        assert AuthenticatorData(answer[2]).is_user_verified()
        assert AuthenticatorData(answer[2]).is_user_present()
        call(2, params, 0x33) # credential use consumed GA/ACFG permissions
        token = protocol.decrypt(secret, call(6, {1: version, 2: 9, 3: public, 6: hashed, 9: 2, 10: rp})[2])
        encrypted = protocol.encrypt(secret, salts)
        extension = {1: public, 2: encrypted, 3: protocol.authenticate(secret, encrypted), 4: version}
        silent_params = {
            1: rp, 2: assertion_hash, 3: [descriptor],
            4: {"hmac-secret": extension}, 5: {"up": False},
        }
        unverified = call(2, silent_params)
        unverified_flags = AuthenticatorData(unverified[2])
        assert not unverified_flags.is_user_verified() and not unverified_flags.is_user_present()
        unverified_output = protocol.decrypt(secret, unverified_flags.extensions["hmac-secret"])
        authenticated_params = silent_params | {
            6: protocol.authenticate(token, assertion_hash), 7: version,
        }
        verified = call(2, authenticated_params)
        assert call(2, authenticated_params)[1] == verified[1]
        verified_flags = AuthenticatorData(verified[2])
        assert verified_flags.is_user_verified() and not verified_flags.is_user_present()
        verified_output = protocol.decrypt(secret, verified_flags.extensions["hmac-secret"])
        assert unverified_output == hmac_results[version]
        assert verified_output != unverified_output
        if version == 1:
            verified_baseline = verified_output
        else:
            assert verified_output == verified_baseline

        token = protocol.decrypt(secret, call(6, {1: version, 2: 9, 3: public, 6: hashed, 9: 0x20})[2])
        message = b"\xff" * 32 + b"\x0d\x02"
        config = {1: 2, 3: version, 4: protocol.authenticate(token, message)}
        call(13, config)
        assert call(4)[4]["alwaysUv"] is True
        call(2, {1: rp, 2: assertion_hash, 3: [descriptor]}, 0x36)
        call(13, config)
        assert call(4)[4]["alwaysUv"] is False
    token = protocol.decrypt(secret, call(6, {1: version, 2: 9, 3: public, 6: hashed, 9: 4})[2])
    def manage(subcommand, params=None, status=0):
        request = {1: subcommand}
        if params is not None:
            request[2] = params
        if subcommand not in [3, 5]:
            message = bytes([subcommand]) + (cbor.encode(params) if params is not None else b"")
            request.update({3: version, 4: protocol.authenticate(token, message)})
        return call(0x0a, request, status)
    # Presence checks precede authentication, and do not authorize mutations.
    for subcommand in (1, 2, 4, 6, 7):
        call(10, {1: subcommand}, 0x36)
        call(10, {1: subcommand, 2: {}, 4: bytes(32)}, 0x14)
        call(10, {1: subcommand, 2: {}, 3: -1, 4: bytes(32)}, 0x02)
        if subcommand in (4, 6, 7):
            call(10, {1: subcommand, 3: 1, 4: bytes(32)}, 0x14)
    call(10, {1: 1, 3: 1, 4: bytes(32)}, 0x33)
    manage(3, status=0x30)
    assert manage(1) == {1: 4, 2: 96}
    assert call(4)[20] == 96
    # Restarting enumeration must preserve each selected RP/hash despite scans
    # of differently-sized records, while grouping duplicate RP records once.
    for _ in range(2):
        info = manage(2)
        assert info == {3: {"id": rp}, 4: hashlib.sha256(rp.encode()).digest(), 5: 3}
        for name in ["blob.example", "rejected.example"]:
            assert manage(3) == {3: {"id": name}, 4: hashlib.sha256(name.encode()).digest()}
        manage(3, status=0x30)
    first = manage(4, {1: hashlib.sha256(rp.encode()).digest()})
    assert first[9] == 2 and first[6]["id"] == b"first"
    second = manage(5)
    assert second[6]["id"] == b"second"
    manage(5, status=0x30)
    manage(4, {1: hashlib.sha256(rp.encode()).digest()})
    card.cmd("deselect FIDO management", 0xa4, 4, data=bytes.fromhex("f000000000"))
    select()
    manage(5, status=0x30)
    # Applet switching also revokes the token and key agreement.
    manage(1, status=0x33)
    public, secret = protocol.encapsulate(call(6, {1: version, 2: 2})[1])
    hashed = protocol.encrypt(secret, hashlib.sha256(pin).digest()[:16])
    token = protocol.decrypt(secret, call(6, {1: version, 2: 9, 3: public, 6: hashed, 9: 4})[2])
    manage(7, {2: first[7], 3: {"id": b"wrong", "name": "Changed"}}, 2)
    manage(7, {2: first[7], 3: {"id": b"first", "name": "Changed", "displayName": "改" * 30}})
    updated = manage(4, {1: hashlib.sha256(rp.encode()).digest(), 0x80: True})
    assert updated[6] == {"id": b"first", "name": "Changed", "displayName": "改" * 21}
    assert 8 not in updated and updated[0x80] == -8
    # Both a same-size patch and a variable-size publication must fail closed.
    for replacement_name in ("Altered", "A different length"):
        wire.command("FAIL_WRITE 80")
        manage(7, {2: first[7], 3: {"id": b"first", "name": replacement_name}}, 0x7f)
        manage(1, status=0x33)
        wire.command("RESET")
        select()
        public, secret = protocol.encapsulate(call(6, {1: version, 2: 2})[1])
        hashed = protocol.encrypt(secret, hashlib.sha256(pin).digest()[:16])
        token = protocol.decrypt(secret, call(6, {1: version, 2: 9, 3: public, 6: hashed, 9: 4})[2])
        assert manage(4, {1: hashlib.sha256(rp.encode()).digest(), 0x80: True}) == updated
    # Repeating normalized (UTF-8 truncated) user information is a no-op.
    manage(7, {2: first[7], 3: {"id": b"first", "name": "Changed", "displayName": "改" * 30}})
    blob_before = manage(4, {1: hashlib.sha256(b"blob.example").digest()})
    other_before = manage(4, {1: hashlib.sha256(b"rejected.example").digest()})
    wire.command("FAIL_WRITE 80")
    manage(6, {2: first[7]}, 0x7f)
    manage(1, status=0x33) # uncertain storage errors revoke volatile authorization
    wire.command("RESET")
    select()
    public, secret = protocol.encapsulate(call(6, {1: version, 2: 2})[1])
    hashed = protocol.encrypt(secret, hashlib.sha256(pin).digest()[:16])
    token = protocol.decrypt(secret, call(6, {1: version, 2: 9, 3: public, 6: hashed, 9: 4})[2])
    assert manage(4, {1: hashlib.sha256(rp.encode()).digest(), 0x80: True}) == updated
    assert manage(1) == {1: 4, 2: 96}
    manage(6, {2: first[7]})
    assert manage(1) == {1: 3, 2: 97}
    assert call(4)[20] == 97
    call(2, {1: rp, 2: assertion_hash, 3: [first[7]]}, 0x2e)
    blob_entry = manage(4, {1: hashlib.sha256(b"blob.example").digest()})
    assert blob_entry == blob_before and blob_entry[11] == blob_key
    manage(6, {2: blob_descriptor})
    assert manage(1) == {1: 2, 2: 98}
    assert call(4)[20] == 98
    assert manage(4, {1: hashlib.sha256(b"rejected.example").digest()}) == other_before
    assert manage(2) == {3: {"id": rp}, 4: hashlib.sha256(rp.encode()).digest(), 5: 2}
    assert manage(3) == {3: {"id": "rejected.example"}, 4: hashlib.sha256(b"rejected.example").digest()}
    manage(3, status=0x30)
    wire.command("RESET")
    select()
    remaining = call(2, {1: rp, 2: assertion_hash})
    assert remaining[4] == {"id": b"second"}
    resident_keys[remaining[1]["id"]].verify(remaining[2] + assertion_hash, remaining[3])
    protocol = PinProtocolV2()
    version = protocol.VERSION
    public, secret = protocol.encapsulate(call(6, {1: version, 2: 2})[1])
    hashed = protocol.encrypt(secret, hashlib.sha256(pin).digest()[:16])
    token = protocol.decrypt(secret, call(6, {1: version, 2: 9, 3: public, 6: hashed, 9: 0x20})[2])
    long_rp = "p" * (254 - len(".example")) + ".example"
    # Cover both prefix and suffix truncation at the maximum RP length. The
    # first-byte mutation collides under C's stored ellipsis/suffix projection.
    other_long_rp = long_rp[:-len(".example")] + ".invalid"
    same_suffix_rp = "q" + long_rp[1:]
    assert len(long_rp) == len(other_long_rp) == len(same_suffix_rp) == 254
    policy = {1: 6, 2: [rp, long_rp]}
    message = b"\xff" * 32 + b"\x0d\x03" + cbor.encode(policy)
    call(13, {1: 3, 2: policy, 3: version, 4: protocol.authenticate(token, message)})
    for origin in [rp, "unauthorized.example", long_rp, other_long_rp, same_suffix_rp]:
        request = {1: client_hash, 2: {"id": origin}, 3: user,
                   4: [{"type": "public-key", "alg": -7}],
                   6: {"credProtect": 2, "minPinLength": True}}
        result = call(1, request)
        auth = AuthenticatorData(result[2])
        assert auth.rp_id_hash == hashlib.sha256(origin.encode()).digest()
        assert auth.extensions == ({"credProtect": 2, "minPinLength": 6} if origin in (rp, long_rp) else {"credProtect": 2})
        verify_attestation(result, client_hash)
    call(1, request | {4: [{"alg": -7}]}, 0x14)
    call(1, request | {4: [{"type": "public-key"}]}, 0x14)
    call(2, {1: rp, 2: assertion_hash, 3: [{"id": descriptor["id"]}]}, 0x14)
    empty = b"\x80" + hashlib.sha256(b"\x80").digest()[:16]
    assert call(12, {1: 960, 3: 0})[1] == empty
    for protocol in [PinProtocolV1(), PinProtocolV2()]:
        version = protocol.VERSION
        public, secret = protocol.encapsulate(call(6, {1: version, 2: 2})[1])
        hashed = protocol.encrypt(secret, hashlib.sha256(pin).digest()[:16])
        token = protocol.decrypt(secret, call(6, {1: version, 2: 9, 3: public, 6: hashed, 9: 0x13, 10: rp})[2])
        token_auth = protocol.authenticate(token, assertion_hash)
        assertion = {1: rp, 2: assertion_hash, 3: [credentials[0][0]], 6: token_auth, 7: version}
        signed = call(2, assertion)
        credentials[0][1].verify(signed[2] + assertion_hash, signed[3])
        assert AuthenticatorData(signed[2]).is_user_verified()
        call(2, assertion, 0x33)
        call(1, {1: client_hash, 2: {"id": rp}, 3: user,
                 4: [{"type": "public-key", "alg": -7}],
                 8: protocol.authenticate(token, client_hash), 9: version}, 0x33)
        # Credential use consumes MC/GA, but this same token must still write blobs.
        def write_blob(fragment, offset, length=None, status=0, byteorder="little", width=None, wire_size=None):
            message = b"\xff" * 32 + b"\x0c\x00" + offset.to_bytes(4, byteorder) + hashlib.sha256(fragment).digest()
            params = {2: fragment, 3: offset, 5: protocol.authenticate(token, message), 6: version}
            if length is not None:
                params[4] = length
            raw = None
            if width is not None:
                # Encode only the payload length overlong; authenticate the exact bytes.
                raw = bytes([0xa0 + len(params), 2, {2: 0x59, 4: 0x5a, 8: 0x5b}[width]])
                raw += len(fragment).to_bytes(width, "big") + fragment
                raw += b"".join(cbor.encode(k) + cbor.encode(v) for k, v in sorted(params.items()) if k != 2)
            if wire_size is not None:
                assert raw is None
                raw = padded_request(12, params, wire_size)[1:]
            return call(12, params, status, raw=raw)
        for width in (2, 4, 8):
            write_blob(empty, 0, len(empty), width=width)
            assert call(12, {1: 960, 3: 0})[1] == empty
        # Split the minimum valid blob at every checksum boundary, including
        # exactly at the hash/checksum boundary and a complete first fragment.
        for checksum_bytes in range(17):
            split = 1 + checksum_bytes
            write_blob(empty[:split], 0, len(empty))
            if split < len(empty):
                write_blob(empty[split:], split)
            assert call(12, {1: 960, 3: 0})[1] == empty
        body = cbor.encode([bytes(range(256)) * 5])
        blob = body + hashlib.sha256(body).digest()[:16]
        write_blob(blob[:700], 0, len(blob))
        write_blob(blob[700:-8], 700) # checksum split across fragments
        write_blob(blob[-8:], len(blob)-8)
        assert call(12, {1: 960, 3: 0})[1] == blob[:960]
        assert call(12, {1: 960, 3: 960})[1] == blob[960:]
        assert call(12, {1: 1, 3: len(blob)})[1] == b""
        write_blob(blob[:700], 0, len(blob))
        write_blob(blob[700:], 700, status=0x33, byteorder="big")
        assert call(12, {1: 960, 3: 0})[1] == blob[:960]
        write_blob(blob[:700], 0, len(blob))
        write_blob(blob[701:], 701, status=4)
        # A rejected offset must not destroy the authenticated upload prefix.
        write_blob(blob[700:], 700)
        assert call(12, {1: 960, 3: 960})[1] == blob[960:]
        write_blob(blob[:700], 0, len(blob))
        write_blob(blob[701:], 701, status=4)
        write_blob(blob[700:] + b"x", 700, status=2)
        write_blob(empty[:-1] + bytes([empty[-1] ^ 1]), 0, len(empty), status=0x3d)
        assert call(12, {1: 960, 3: 0})[1] == blob[:960]
        # The advertised1296-byte request budget permits1232-byte fragments.
        # Authentication covers the actual fragment; the ignored parameter
        # exercises exact total-request bounds without changing blob semantics.
        for size in (1023, 1024, 1025, 1295, 1296):
            fragment_size = 900 if size < 1295 else 1232
            body = cbor.encode([bytes(fragment_size - 20)])
            maximal = body + hashlib.sha256(body).digest()[:16]
            assert len(maximal) == fragment_size
            write_blob(maximal, 0, len(maximal), wire_size=size)
            assert call(12, {1: 1232, 3: 0})[1] == maximal
        call(12, {1: 1233, 3: 0}, status=3)
        write_blob(bytes(1233), 0, 1233, status=3)
        write_blob(blob[:700], 0, len(blob))
        write_blob(blob[700:], 700)
        write_blob(empty[:1], 0, len(empty))
        wire.command("RESET")
        select()
        assert call(12, {1: 960, 3: 960})[1] == blob[960:]
    # Maximal user metadata and extensions exceed the 528-byte output workspace.
    protocol = PinProtocolV2()
    public, secret = protocol.encapsulate(call(6, {1: 2, 2: 2})[1])
    hashed = protocol.encrypt(secret, hashlib.sha256(pin).digest()[:16])
    def permission(mask):
        return protocol.decrypt(secret, call(6, {1: 2, 2: 9, 3: public, 6: hashed, 9: mask, 10: "full.example"})[2])
    full_keys, full_blob_keys = {}, {}
    for payment in [False, True]:
        extensions = {"credBlob": b"b" * 32, "largeBlobKey": True, "hmac-secret": True}
        if payment:
            extensions["thirdPartyPayment"] = True
        token = permission(1)
        registration = {1: client_hash, 2: {"id": "full.example"},
                        3: {"id": bytes([payment]) * 64, "name": "n" * 64, "displayName": "d" * 64},
                        4: [{"type": "public-key", "alg": -7 if payment else -49}], 6: extensions, 7: {"rk": True},
                        8: protocol.authenticate(token, client_hash), 9: 2}
        if not payment:
            call(1, registration | {6: extensions | {"thirdPartyPayment": False}}, 0x2c)
        result = call(1, registration)
        auth = AuthenticatorData(result[2])
        full_keys[auth.credential_data.credential_id] = auth.credential_data.public_key
        verify_attestation(result, client_hash)
        assert auth.is_user_verified()
        full_blob_keys[auth.credential_data.credential_id] = result[5]
    token = permission(2)
    encrypted = protocol.encrypt(secret, salts)
    result = call(2, {1: "full.example", 2: assertion_hash,
                     4: {"credBlob": True, "thirdPartyPayment": True,
                         "hmac-secret": {1: public, 2: encrypted, 3: protocol.authenticate(secret, encrypted), 4: 2}},
                     6: protocol.authenticate(token, assertion_hash), 7: 2})
    following = call(8)
    for answer, payment in [(result, True), (following, False)]:
        assert len(cbor.encode(answer)) + 1 > 528
        auth = AuthenticatorData(answer[2])
        assert auth.extensions["credBlob"] == b"b" * 32
        assert auth.extensions["thirdPartyPayment"] is payment
        assert len(protocol.decrypt(secret, auth.extensions["hmac-secret"])) == 64
        assert len(answer[4]["name"]) == len(answer[4]["displayName"]) == 64
        assert answer[7] == full_blob_keys[answer[1]["id"]]
        verify_credential(full_keys[answer[1]["id"]], answer[2]+assertion_hash, answer[3])
    call(8, status=0x30)
    # SM2 follows the C wire contract: curve 9, alg -54, raw r||s,
    # SM3(ZA || authData || clientDataHash), with the standard identity.
    assert {"alg": -54, "type": "public-key"} in call(4)[10]
    token = permission(1)
    registration = {1: client_hash, 2: {"id": "full.example"}, 3: {"id": b"sm2"},
                    4: [{"type": "public-key", "alg": -54}], 7: {"rk": True},
                    8: protocol.authenticate(token, client_hash), 9: 2}
    result = call(1, registration)
    auth = AuthenticatorData(result[2])
    cose = auth.credential_data.public_key
    assert cose[1] == 2 and cose[3] == -54 and cose[-1] == 9
    sm2_public = cose[-2] + cose[-3]
    sm2_handle = {"id": auth.credential_data.credential_id, "type": "public-key"}
    def verify_sm2(message, signature):
        assert len(signature) == 64
        digest = sm2.sm3(sm2.sm2_z(sm2.ID_DEFAULT, sm2_public) + message)
        r, t = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
        assert 0 < r < sm2.N and 0 < t < sm2.N and (r + t) % sm2.N != 0
        point = sm2.point_add(sm2.point_mul(t, sm2.G),
                             sm2.point_mul((r + t) % sm2.N, (sm2.b2i(cose[-2]), sm2.b2i(cose[-3]))))
        assert point is not None and (int.from_bytes(digest, "big") + point[0]) % sm2.N == r
    assert result[3]["alg"] == -7
    verify_attestation(result, client_hash)
    assertion = call(2, {1: "full.example", 2: assertion_hash, 3: [sm2_handle]})
    verify_sm2(assertion[2] + assertion_hash, assertion[3])
    call(2, {1: "other.example", 2: assertion_hash, 3: [sm2_handle]}, 0x2e)
    tampered = sm2_handle | {"id": b"\x00" + sm2_handle["id"][1:]}
    call(2, {1: "full.example", 2: assertion_hash, 3: [tampered]}, 0x2e)
    token = permission(4)
    entries = [manage(4, {1: hashlib.sha256(b"full.example").digest()})]
    entries.extend(manage(5) for _ in range(entries[0][9] - 1))
    stored = next(entry for entry in entries if entry[7] == sm2_handle)
    assert stored[8] == cose
    for entry in entries:
        if entry[7] != sm2_handle:
            assert entry[8] == full_keys[entry[7]["id"]]
    metadata = [manage(4, {1: hashlib.sha256(b"full.example").digest(), 0x80: True})]
    metadata.extend(manage(5) for _ in range(metadata[0][9]-1))
    assert len(metadata) == 3
    for entry in metadata:
        assert 8 not in entry
        assert entry[0x80] == (-54 if entry[7] == sm2_handle else full_keys[entry[7]["id"]][3])
        assert entry[12] is (entry[6]["id"] == b"\x01" * 64)
    wire.command("RESET")
    select()
    assertion = call(2, {1: "full.example", 2: assertion_hash, 3: [sm2_handle]})
    verify_sm2(assertion[2] + assertion_hash, assertion[3])
    # Set and clear forcePINChange through authenticated configuration/PIN commands.
    protocol = PinProtocolV2()
    public, secret = protocol.encapsulate(call(6, {1: 2, 2: 2})[1])
    hashed = protocol.encrypt(secret, hashlib.sha256(pin).digest()[:16])
    token = permission(0x20)
    policy = {3: True}
    message = b"\xff" * 32 + b"\x0d\x03" + cbor.encode(policy)
    call(13, {1: 3, 2: policy, 3: 2, 4: protocol.authenticate(token, message)})
    forced = call(4)
    assert forced[12] is True
    wire.command("RESET")
    select()
    assert call(4) == forced
    public, secret = protocol.encapsulate(call(6, {1: 2, 2: 2})[1])
    hashed = protocol.encrypt(secret, hashlib.sha256(pin).digest()[:16])
    call(6, {1: 2, 2: 9, 3: public, 6: hashed, 9: 0x20}, 0x37)
    encrypted = protocol.encrypt(secret, pin.ljust(64, b"\0"))
    call(6, {1: 2, 2: 4, 3: public, 4: protocol.authenticate(secret, encrypted + hashed),
             5: encrypted, 6: hashed})
    assert 12 not in call(4)
    return {"passed": True, "algorithms": ["ES256", "Ed25519", "Ed448", "ES384", "SM2", "ML-DSA-65", "ML-DSA-44"], "checks": len(card.checks)}


def algorithm_policy(full_path, restricted_path):
    # Real credentials survive a firmware-policy change. Transfer only persistent
    # records, never session state; both processes use the normal crypto adapters.
    with connection(full_path) as full, connection(restricted_path) as restricted:
        source, target = Card(full), Card(restricted)
        attest = provision(source)
        target_attest = provision(target)
        for card in (source, target):
            card.cmd("FIDO", 0xa4, 4, data=bytes.fromhex("f043414e4f464944"))
        def call(card, command, params=None, status=0):
            answer = card.cmd("algorithm policy", 0x10, cla=0x80,
                              data=bytes([command]) + (cbor.encode(params) if params is not None else b""))
            assert answer[0] == status, (command, answer.hex(), status)
            return cbor.decode(answer[1:]) if len(answer) > 1 else {}
        assert [a["alg"] for a in call(source, 4)[10]] == [-7, -8, -35, -53, -49, -48, -50, -54]
        assert [a["alg"] for a in call(target, 4)[10]] == [-7, -8]
        challenge = hashlib.sha256(b"policy migration").digest()
        rp = "policy.example"
        # Disallowed residents surround permitted records to check continuation.
        algorithms = [-54, -7, -35, -49, -48, -50, -8]
        credentials = []
        for resident in (False, True):
            for i, algorithm in enumerate(algorithms):
                request = {1: challenge, 2: {"id": rp}, 3: {"id": bytes([i])},
                           4: [{"type": "public-key", "alg": algorithm}], 7: {"rk": resident}}
                answer = call(source, 1, request)
                attest(answer, challenge)
                data = AuthenticatorData(answer[2]).credential_data
                credentials.append((resident, algorithm, {"id": data.credential_id, "type": "public-key"}, data.public_key))
        for record in [78, *range(80, 80 + (len(algorithms) + 3) // 4)]:
            data = full.command(f"RECORD {record}")
            assert data[-2:] == b"\x90\x00"
            assert restricted.command(f"RECORD {record} {data[:-2].hex()}") == b"\x90\x00"
        restricted.command("RESET")
        target.cmd("FIDO", 0xa4, 4, data=bytes.fromhex("f043414e4f464944"))
        for resident, algorithm, descriptor, key in credentials:
            params = {1: rp, 2: challenge, 3: [descriptor]}
            allowed = algorithm in (-7, -8)
            answer = call(target, 2, params, 0 if allowed else 0x2e)
            if allowed:
                key.verify(answer[2] + challenge, answer[3])
        answer = call(target, 2, {1: rp, 2: challenge,
                                 3: [credentials[0][2], credentials[1][2]]})
        assert answer[1] == credentials[1][2]
        credentials[1][3].verify(answer[2] + challenge, answer[3])
        answer = call(target, 2, {1: rp, 2: challenge})
        assert answer[5] == 2
        keys = {descriptor["id"]: key for _, algorithm, descriptor, key in credentials if algorithm in (-7, -8)}
        keys[answer[1]["id"]].verify(answer[2] + challenge, answer[3])
        following = call(target, 8)
        assert following[1] != answer[1]
        keys[following[1]["id"]].verify(following[2] + challenge, following[3])
        call(target, 8, status=0x30)
        for algorithm in algorithms:
            params = {1: challenge, 2: {"id": rp}, 3: {"id": b"new"},
                      4: [{"type": "public-key", "alg": algorithm}]}
            if algorithm not in (-7, -8):
                call(target, 1, params, 0x26)
                params[4].append({"type": "public-key", "alg": -8})
            answer = call(target, 1, params)
            target_attest(answer, challenge)
            assert AuthenticatorData(answer[2]).credential_data.public_key[3] == (algorithm if algorithm in (-7, -8) else -8)
        excluded = {1: challenge, 2: {"id": rp}, 3: {"id": b"excluded"},
                    4: [{"type": "public-key", "alg": -7}], 5: [credentials[1][2]]}
        call(target, 1, excluded, 0x19)
        target_attest(call(target, 1, excluded | {5: [credentials[0][2]]}), challenge)
        # Restriction must not hide or prevent deletion of existing credentials.
        protocol = PinProtocolV2()
        public, secret = protocol.encapsulate(call(target, 6, {1: 2, 2: 2})[1])
        pin = b"12345678"
        encrypted = protocol.encrypt(secret, pin.ljust(64, b"\0"))
        call(target, 6, {1: 2, 2: 3, 3: public, 4: protocol.authenticate(secret, encrypted), 5: encrypted})
        hashed = protocol.encrypt(secret, hashlib.sha256(pin).digest()[:16])
        token = protocol.decrypt(secret, call(target, 6, {1: 2, 2: 9, 3: public, 6: hashed, 9: 4})[2])
        def manage(command, params=None):
            request = {1: command}
            if params is not None:
                request[2] = params
            if command != 5:
                message = bytes([command]) + (cbor.encode(params) if params is not None else b"")
                request.update({3: 2, 4: protocol.authenticate(token, message)})
            return call(target, 10, request)
        assert manage(1) == {1: len(algorithms), 2: 100 - len(algorithms)}
        answer = manage(4, {1: hashlib.sha256(rp.encode()).digest()})
        assert answer[9] == len(algorithms)
        for i, (_, algorithm, descriptor, key) in enumerate(credentials[len(algorithms):]):
            if i:
                answer = manage(5)
            assert answer[7] == descriptor and answer[8] == key
        for _, algorithm, descriptor, _ in credentials[len(algorithms):]:
            if algorithm not in (-7, -8):
                manage(6, {2: descriptor})
        assert manage(1) == {1: 2, 2: 98}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True)
    parser.add_argument("--restricted-host")
    args = parser.parse_args()
    with connection(args.host) as wire:
        print(json.dumps(run(wire), indent=2))
    if args.restricted_host:
        algorithm_policy(args.host, args.restricted_host)


if __name__ == "__main__":
    main()
