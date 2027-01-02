#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check authentication response bytes, continuation and signatures over real transports."""
import argparse
import hashlib
import json
from pathlib import Path
import queue
import subprocess
import sys
import tempfile
import threading

from fido2 import cbor
from fido2.ctap2.base import AuthenticatorData
from fido2.ctap2.pin import PinProtocolV1

from wire_replay import digest
from large_blob_vectors import hid_reports

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/integration"))
from card_test import Card
from ctap_fixture import provision, verify_credential

NFC_AID = bytes.fromhex("a0000006472f0001")
USB_AID = bytes.fromhex("f043414e4f464944")
ADMIN_AID = bytes.fromhex("f000000000")
SUCCESS = 0x9000
SOURCE_CHUNK = 250
BUFFER_CHUNK = 256
INF_BYTES = 29
HID_CBOR = 0x90


class Nfc:
    def __init__(self, runner, kind="nfc"):
        self.kind = kind
        self.directory = tempfile.TemporaryDirectory(prefix="auth-response-")
        flags = ["--nfc-wire"] if kind == "nfc" else ["--usb-wire", "--auto-touch"]
        self.process = subprocess.Popen(
            [str(runner), *flags],
            cwd=self.directory.name, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, bufsize=1,
        )
        self.lines = queue.Queue()
        self.diagnostics = []
        self.stderr = []
        self.trace = []
        self.apdus = []
        self.number = 0
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()
        self.error_reader = threading.Thread(target=self._errors, daemon=True)
        self.error_reader.start()

    def _read(self):
        for line in self.process.stdout:
            if line.startswith(("WIRE ", "HID ", "BULK ")):
                key, value = line.rstrip("\n").split(" ", 1)
                self.lines.put((key, value))
            else:
                self.diagnostics.append(line.rstrip())
        self.lines.put(None)

    def _errors(self):
        self.stderr.extend(self.process.stderr)

    def retap(self):
        self.process.stdin.write("POWER 0\n")
        self.process.stdin.flush()
        assert self.lines.get(timeout=30) == ("WIRE", "")
        self.trace.append(dict(control="POWER 0", response=""))
        self.number = 0

    def packet(self, frame):
        self.process.stdin.write("NFC " + (frame + b"\0\0").hex() + "\n")
        self.process.stdin.flush()
        line = self.lines.get(timeout=30)
        assert line is not None, (self.process.poll(), self.diagnostics, self.stderr)
        key, reply = line
        assert key == "WIRE", line
        result = bytes.fromhex(reply)
        self.trace.append(dict(packet=frame.hex(), response=reply))
        assert 0 < len(result) <= INF_BYTES + 1, result.hex()
        return result

    def transmit(self, frame):
        chunks = [frame[i:i + INF_BYTES] for i in range(0, len(frame), INF_BYTES)]
        for index, chunk in enumerate(chunks):
            more = index + 1 < len(chunks)
            pcb = self.number | (0x12 if more else 0x02)
            reply = self.packet(bytes([pcb]) + chunk)
            if more:
                assert reply == bytes([0xa2 | self.number]), reply.hex()
                self.number ^= 1
        data, segments = bytearray(), []
        while True:
            assert reply[0] in (0x02 | self.number, 0x12 | self.number), reply.hex()
            data.extend(reply[1:])
            segments.append(len(reply) - 1)
            if not reply[0] & 0x10:
                break
            self.number ^= 1
            reply = self.packet(bytes([0xa2 | self.number]))
        self.number ^= 1
        assert len(data) >= 2, data.hex()
        self.apdus.append(dict(request=frame.hex(), response=data.hex(), rf_lengths=segments))
        return bytes(data[:-2]), data[-2], data[-1]

    def close(self):
        if self.process.poll() is None:
            self.process.stdin.close()
            try:
                code = self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
                raise
        else:
            code = self.process.returncode
        self.reader.join(timeout=5)
        self.error_reader.join(timeout=5)
        self.directory.cleanup()
        assert code == 0, (code, self.diagnostics, self.stderr)


class Usb(Nfc):
    def __init__(self, runner, kind):
        super().__init__(runner, kind)
        self.sequence = 0
        assert self.ccid(0x62, b"")

    def event(self, command, data=b""):
        if command == "TICK":
            assert isinstance(data, int) and 0 <= data <= 0xffffffff
            encoded = str(data)
        else:
            encoded = data.hex()
        self.process.stdin.write(command + " " + encoded + "\n")
        self.process.stdin.flush()
        result = {}
        for key in ("WIRE", "HID", "BULK"):
            line = self.lines.get(timeout=30)
            assert line is not None, (self.process.poll(), self.diagnostics, self.stderr)
            observed, value = line
            assert observed == key and value != "STALL", line
            result[key] = bytes.fromhex(value)
        self.trace.append(dict(operation=command, data=encoded,
                               response={key: value.hex() for key, value in result.items()}))
        return result

    def hid(self, command, body, staged_refusal=False, cid=0x12345678):
        channel = cid.to_bytes(4, "big")
        frames = hid_reports(command, body, channel)
        reports = bytearray()
        # A rejected initial staged header must not be followed by its payload.
        for frame in frames[:1] if staged_refusal else frames:
            event = self.event('HID', frame)
            assert not event['WIRE'] and not event['BULK'], event
            reports.extend(event['HID'])
        payload, tag, total, sequence = bytearray(), None, None, 0
        offset = 0
        while offset < len(reports) or (total is not None and len(payload) < total):
            if offset == len(reports):
                event = self.event("POLL")
                assert event["HID"] and not event["WIRE"] and not event["BULK"], event
                reports.extend(event["HID"])
            packet = reports[offset:offset + 64]
            offset += 64
            assert len(packet) == 64 and packet[:4] == channel
            if packet[4] == 0xbb:
                assert packet[5:8] in (b'\0\x01\x01', b'\0\x01\x02')
                continue
            if tag is None:
                tag = packet[4]
                total = int.from_bytes(packet[5:7], 'big')
                start = 7
            else:
                assert packet[4] == sequence
                sequence += 1
                start = 5
            payload.extend(packet[start:start + min(64 - start, total - len(payload))])
        assert tag is not None and len(payload) == total, reports.hex()
        return tag, bytes(payload)

    def reset_hid(self):
        # Standard SET_INTERFACE, alternate 0 for the CTAPHID interface.
        self.event("SETUP", bytes.fromhex("010b000000000000"))
        self.event("IN")

    def tick(self, milliseconds):
        result = self.event("TICK", milliseconds)
        assert not any(result.values()), result

    def ccid(self, command, body):
        self.sequence = (self.sequence + 1) % 256
        header = bytes([command]) + len(body).to_bytes(4, "little") + bytes([0, self.sequence, 0, 0, 0])
        raw = header + body
        for offset in range(0, len(raw), 64):
            result = self.event("CCID", raw[offset:offset + 64])
            assert not result["HID"] and not result["WIRE"]
            if offset + 64 < len(raw):
                assert not result["BULK"]
        reply = result["BULK"]
        assert len(reply) >= 10 and reply[0] == 0x80
        assert int.from_bytes(reply[1:5], "little") == len(reply) - 10
        assert reply[5:10] == bytes([0, self.sequence, 0, 0, 0]), reply.hex()
        return reply[10:]

    def web(self, body):
        def setup(direction, request, length):
            return bytes([direction, request, 0, 0, 1, 0]) + length.to_bytes(2, "little")
        assert not self.event("SETUP", setup(0x41, 0, len(body)))["WIRE"]
        for offset in range(0, len(body), 16):
            assert not self.event("OUT", body[offset:offset + 16])["WIRE"]
        self.event("IN")
        # Fetch at most the complete short response. A terminating short packet
        # tells the host its actual size; no implementation response is predicted.
        reply = self.event("SETUP", setup(0xc1, 1, 258))["WIRE"]
        part = reply
        while len(part) == 16:
            part = self.event("IN")["WIRE"]
            reply += part
        self.event("IN")
        self.event("OUT")
        return reply

    def transmit(self, frame):
        if self.kind == "webusb":
            reply = self.web(frame)
        else:
            reply = self.ccid(0x6f, frame)
        assert len(reply) >= 2, reply.hex()
        self.apdus.append(dict(request=frame.hex(), response=reply.hex()))
        return reply[:-2], reply[-2], reply[-1]


class Checks:
    def __init__(self, wire):
        self.wire = wire
        self.card = Card(wire)
        self.cases = []

    def select(self, aid=None):
        if aid is None:
            aid = NFC_AID if self.wire.kind == "nfc" else USB_AID
        reply = self.card.cmd("select", 0xa4, 4, data=aid)
        if aid in (NFC_AID, USB_AID):
            assert reply == b"FIDO_2_0"

    def fresh_nfc_presence(self):
        if self.wire.kind == "nfc":
            # Each power-on grant covers one credential operation. Reselect
            # FIDO after the simulated lift and re-tap clears the selection.
            self.wire.retap()
            self.select()

    def certificate(self, data):
        self.select(ADMIN_AID)
        self.card.cmd("verify admin", 0x20, data=b"123456")
        self.card.cmd("certificate", 2, data=data)
        self.select()

    def command(self, label, ins, data=b"", cla=0, limit=256, source=False,
                extended=False, drain=True):
        start = len(self.wire.apdus)
        if extended:
            raw = bytes([cla, ins, 0, 0, 0]) + len(data).to_bytes(2, "big") + data
            raw += (limit % 65536).to_bytes(2, "big")
            part, hi, lo = self.wire.transmit(raw)
        else:
            chunks = [data[i:i + 193] for i in range(0, len(data), 193)] or [b""]
            for chunk in chunks[:-1]:
                assert self.wire.transmit(Card.frame(ins, 0, 0, chunk, cla | 0x10, None)) == (b"", 0x90, 0)
            part, hi, lo = self.wire.transmit(Card.frame(ins, 0, 0, chunks[-1], cla, limit))
        response = bytearray(part)
        windows = [(len(part), hi * 256 + lo, limit)]
        observations = [self.wire.apdus[-1]]
        while hi == 0x61 and drain:
            part, hi, lo = self.wire.transmit(bytes.fromhex("00c0000000"))
            response.extend(part)
            windows.append((len(part), hi * 256 + lo, 256))
            observations.append(self.wire.apdus[-1])
        total = len(response)
        if drain:
            assert hi * 256 + lo == SUCCESS, (label, response.hex(), hex(hi * 256 + lo))
            remaining = total
            for index, (length, status, le) in enumerate(windows):
                if extended and index == 0:
                    capacity = le
                else:
                    capacity = min(le, SOURCE_CHUNK if source else BUFFER_CHUNK)
                assert length == min(remaining, capacity), (label, total, windows, capacity)
                remaining -= length
                expected = (0x6100 | min(remaining, 255)) if remaining else SUCCESS
                assert status == expected, (label, windows, hex(expected))
                # Extended FIDO suppresses internal status words but keeps the
                # source's250-byte boundaries in its RF frame sequence.
                internal = [length]
                if extended and index == 0:
                    internal = [min(SOURCE_CHUNK, length - offset)
                                for offset in range(0, length, SOURCE_CHUNK)] or [0]
                internal[-1] += 2
                rf = [min(INF_BYTES, segment - offset) for segment in internal
                      for offset in range(0, segment, INF_BYTES)]
                if self.wire.kind == "nfc":
                    assert observations[index]["rf_lengths"] == rf, (label, rf, observations[index])
            assert remaining == 0
        else:
            assert hi == 0x61 and len(part) == min(limit, SOURCE_CHUNK if source else BUFFER_CHUNK)
        self.cases.append(dict(case=label, passed=True, response_bytes=total, source=source,
                               windows=windows, apdus=self.wire.apdus[start:]))
        return bytes(response)

    def ctap_with_presence(self, label, command, params, **kwargs):
        self.fresh_nfc_presence()
        return self.ctap(label, command, params, **kwargs)

    def ctap(self, label, command, params=None, **kwargs):
        answer = self.command(label, 0x10, bytes([command]) + (cbor.encode(params) if params is not None else b""),
                              cla=0x80, **kwargs)
        assert answer[0] == 0, (label, answer.hex())
        return cbor.decode(answer[1:]) if len(answer) > 1 else {}


def check_assertion_handoffs(checks, rp, challenge, keys, blob_keys):
    wire = checks.wire
    request = {1: rp, 2: challenge, 4: {"credBlob": True, "largeBlobKey": True}}
    get = b"\x02" + cbor.encode(request)
    next_assertion = b"\x08"
    not_allowed = b"\x30"

    def verify(result):
        verify_credential(keys[result[1]["id"]], result[2] + challenge, result[3])
        assert AuthenticatorData(result[2]).extensions == {"credBlob": b"b" * 32}
        assert result[7] == blob_keys[result[1]["id"]]

    def verify_hid(body, **kwargs):
        tag, answer = wire.hid(HID_CBOR, body, **kwargs)
        assert tag == HID_CBOR and answer[0] == 0
        verify(cbor.decode(answer[1:]))

    def rejected(label):
        assert checks.command(label, 0x10, next_assertion, cla=0x80) == not_allowed

    checks.fresh_nfc_presence()
    verify(checks.ctap("handoff-discover", 2, request, source=True))
    if wire.kind == "nfc":
        checks.fresh_nfc_presence()
        rejected("retap-revokes-assertion")
        return

    if wire.kind == "ccid":
        # Reject a malformed first EP0 command without committing a takeover.
        assert wire.web(b"\x00\x20\x00") == b"\x67\x00"
    # A control requiring PKE and a refused handoff both preserve APDU state.
    ping = bytes(193)
    assert wire.hid(0x81, ping) == (0x81, ping)
    verify(checks.ctap("staged-ping-preserves-assertion", 8, source=True))
    first = checks.command("handoff-short-read", 0x10, get, cla=0x80, limit=1, drain=False, source=True)
    assert wire.hid(HID_CBOR, next_assertion) == (0xbf, b"\x06")
    rest = checks.command("handoff-drain", 0xc0, source=True)
    assert first == b"\0"
    verify(cbor.decode(rest))
    verify(checks.ctap("busy-preserves-next", 8, source=True))

    # A committed handoff in either direction returns only an error byte.
    assert wire.hid(HID_CBOR, next_assertion) == (HID_CBOR, not_allowed)
    verify_hid(get)
    nonce = bytes(range(8))
    tag, init = wire.hid(0x86, nonce)
    assert tag == 0x86 and init[:8] == nonce
    verify_hid(next_assertion, cid=0x12345679)
    rejected("hid-to-apdu-revokes-next")

    verify_hid(get)
    wire.reset_hid()
    assert wire.hid(HID_CBOR, next_assertion) == (HID_CBOR, not_allowed)
    # Reset after APDU restoration retires the cursor but leaves a signed
    # response already lent to GET RESPONSE intact.
    first = checks.command("reset-short-read", 0x10, get, cla=0x80, limit=1, drain=False, source=True)
    wire.reset_hid()
    rest = checks.command("reset-drain", 0xc0, source=True)
    assert first == b"\0"
    verify(cbor.decode(rest))
    rejected("hid-reset-revokes-next")

    if wire.kind == "ccid":
        verify(checks.ctap("slot-discover", 2, request, source=True))
        assert wire.ccid(0x62, b"")
        checks.select()
        rejected("slot-power-revokes-assertion")
        verify_hid(get)
        wire.event("RESET")
        for setup in ("0005110000000000", "0009010000000000"):
            wire.event("SETUP", bytes.fromhex(setup))
            wire.event("IN")
        assert wire.hid(HID_CBOR, next_assertion) == (HID_CBOR, not_allowed)
        assert wire.ccid(0x62, b"")
        checks.select()


def check_blob_handoffs(checks):
    wire = checks.wire
    # Even a PIN-free upload owns a staging reservation across commands.
    body = b"\x80"
    tail = hashlib.sha256(body).digest()[:16]
    start = {2: body, 3: 0, 4: len(body) + len(tail)}
    end = {2: tail, 3: 1}
    fragment = b"\x0c" + cbor.encode(end)
    checks.ctap("start-blob", 12, start)
    wire.reset_hid()
    assert checks.command("stale-blob", 0x10, fragment, cla=0x80) == b"\x04"
    checks.ctap("restart-blob", 12, start)
    assert wire.hid(HID_CBOR, fragment) == (HID_CBOR, b"\x04")
    assert wire.hid(HID_CBOR, b"\x0c" + cbor.encode(start)) == (HID_CBOR, b"\x00")
    assert checks.command("hid-blob-after-handoff", 0x10, fragment, cla=0x80) == b"\x04"
    checks.ctap("same-domain-start", 12, start)
    checks.ctap("same-domain-end", 12, end)


def suite(wire):
    checks = Checks(wire)
    verify_attestation = provision(checks.card)
    checks.select()
    rp = "response.example"
    challenge = hashlib.sha256(b"CTAP response source contract").digest()
    credentials = []
    blob_keys = {}
    for algorithm in (-7, -8, -35, -49, -48):
        params = {1: challenge, 2: {"id": rp}, 3: {"id": bytes([len(credentials) + 1]) * 64},
                  4: [{"type": "public-key", "alg": algorithm}]}
        result = checks.ctap_with_presence(f"make-{algorithm}", 1, params, source=True)
        verify_attestation(result, challenge)
        auth = AuthenticatorData(result[2])
        assert auth.rp_id_hash == hashlib.sha256(rp.encode()).digest()
        descriptor = {"type": "public-key", "id": auth.credential_data.credential_id}
        short = checks.ctap_with_presence(f"assert-{algorithm}-no-extensions", 2,
                            {1: rp, 2: challenge, 3: [descriptor]}, source=algorithm in (-49, -48))
        verify_credential(auth.credential_data.public_key, short[2] + challenge, short[3])
        assert short[1] == descriptor and AuthenticatorData(short[2]).counter > auth.counter
        resident = checks.ctap_with_presence(f"make-{algorithm}-resident", 1,
                               params | {3: params[3] | {"name": "n" * 63, "displayName": "d" * 63},
                                         6: {"credBlob": b"b" * 32, "largeBlobKey": True}, 7: {"rk": True}},
                               source=True)
        verify_attestation(resident, challenge)
        auth = AuthenticatorData(resident[2])
        assert auth.extensions == {"credBlob": True}
        credentials.append((algorithm, auth.credential_data))
        assert len(resident[5]) == 32
        blob_keys[auth.credential_data.credential_id] = resident[5]
        descriptor = {"type": "public-key", "id": auth.credential_data.credential_id}
        # The classic response crosses256 with the resident user, credBlob and
        # largeBlobKey. The request uses its real stored credential, never a record injection.
        large = checks.ctap_with_presence(f"assert-{algorithm}-extensions", 2,
                            {1: rp, 2: challenge, 3: [descriptor], 4: {"credBlob": True, "largeBlobKey": True}}, source=True)
        assert len(cbor.encode(large)) + 1 > BUFFER_CHUNK
        verify_credential(auth.credential_data.public_key, large[2] + challenge, large[3])
        assert AuthenticatorData(large[2]).extensions == {"credBlob": b"b" * 32}

    # GetNextAssertion uses the same ordinary-CBOR source classification.
    by_id = {auth.credential_id: auth.public_key for _, auth in credentials}
    checks.fresh_nfc_presence()
    for index in range(len(credentials)):
        result = checks.ctap(f"discover-{index}", 2 if index == 0 else 8,
                             {1: rp, 2: challenge, 4: {"credBlob": True, "largeBlobKey": True}} if index == 0 else None,
                             source=True)
        verify_credential(by_id[result[1]["id"]], result[2] + challenge, result[3])
        assert result.get(5) == (len(credentials) if index == 0 else None)

    check_assertion_handoffs(checks, rp, challenge, by_id, blob_keys)
    if isinstance(wire, Usb):
        check_blob_handoffs(checks)

    # Exercise finite Le on a source-backed classic MC. Use the same resident
    # identity so this replaces one entry rather than exhausting the store.
    classic = {1: challenge, 2: {"id": rp}, 3: {"id": b"finite"},
               4: [{"type": "public-key", "alg": -7}]}
    for le in (1, 249, 250, 251, 255, 256):
        result = checks.ctap_with_presence(f"make-Le-{le}", 1, classic, source=True, limit=le)
        verify_attestation(result, challenge)
    if wire.kind == "nfc":
        result = checks.ctap_with_presence("make-extended-unlimited", 1, classic, source=True, extended=True, limit=65536)
        verify_attestation(result, challenge)
        result = checks.ctap_with_presence("make-extended-finite", 1, classic, source=True, extended=True, limit=251)
        verify_attestation(result, challenge)
    # Classical credential-management output is Prepared in Rust. Long user
    # metadata makes it exceed256; PQ enumeration shares the same command path.
    protocol = PinProtocolV1()
    public, secret = protocol.encapsulate(checks.ctap("key-agreement", 6, {1: 1, 2: 2})[1])
    pin = b"12345678"
    encrypted = protocol.encrypt(secret, pin.ljust(64, b"\0"))
    checks.ctap("set-pin", 6, {1: 1, 2: 3, 3: public,
                               4: protocol.authenticate(secret, encrypted), 5: encrypted})
    hashed = protocol.encrypt(secret, hashlib.sha256(pin).digest()[:16])
    token = protocol.decrypt(secret, checks.ctap("management-token", 6,
                                              {1: 1, 2: 9, 3: public, 6: hashed, 9: 4})[2])
    parameters = {1: hashlib.sha256(rp.encode()).digest()}
    begin = {1: 4, 2: parameters, 3: 1,
             4: protocol.authenticate(token, b"\x04" + cbor.encode(parameters))}
    enumerated = set()
    for index in range(len(credentials)):
        entry = checks.ctap(f"management-{index}", 10, begin if index == 0 else {1: 5}, source=True)
        assert len(cbor.encode(entry)) + 1 > BUFFER_CHUNK
        handle = entry[7]["id"]
        assert handle not in enumerated and entry[8] == by_id[handle]
        enumerated.add(handle)
        assert entry[6]["name"] == "n" * 63 and entry[6]["displayName"] == "d" * 63
        assert len(entry[6]["id"]) == 64
        assert entry.get(9) == (len(credentials) if index == 0 else None)
    assert enumerated == set(by_id)

    if isinstance(wire, Usb):
        checks.ctap("management-before-reset", 10, begin, source=True)
        wire.reset_hid()
        assert checks.command("stale-cursor", 0x10, b"\x0a" + cbor.encode({1: 5}), cla=0x80) == b"\x30"
        assert checks.command("stale-token", 0x10, b"\x0a" + cbor.encode(begin), cla=0x80) == b"\x33"

    # Ed25519's fixed signature width lets the independent CBOR codec choose
    # user lengths that make an ordinary response exactly256 or257 bytes.
    handle_bytes = len(next(auth.credential_id for algorithm, auth in credentials if algorithm == -8))
    boundary_rp = "boundary.example"
    for target in (256, 257):
        length = next(n for n in range(1, 65) if len(cbor.encode({
            1: {"type": "public-key", "id": bytes(handle_bytes)}, 2: bytes(37),
            3: bytes(64), 4: {"id": bytes(n)}, 7: bytes(32)})) + 1 == target)
        # Setting a PIN above makes subsequent MC require a PIN authorization.
        # Obtain a token for MC/GA on this RP through the real PIN protocol.
        checks.fresh_nfc_presence()
        public, secret = protocol.encapsulate(checks.ctap(f"boundary-agreement-{target}", 6, {1: 1, 2: 2})[1])
        hashed = protocol.encrypt(secret, hashlib.sha256(pin).digest()[:16])
        boundary_token = protocol.decrypt(secret, checks.ctap(f"boundary-token-{target}", 6,
            {1: 1, 2: 9, 3: public, 6: hashed, 9: 3, 10: boundary_rp})[2])
        auth_param = protocol.authenticate(boundary_token, challenge)
        result = checks.ctap(f"boundary-make-{target}", 1,
            {1: challenge, 2: {"id": boundary_rp}, 3: {"id": bytes([target % 256]) * length},
             4: [{"type": "public-key", "alg": -8}], 6: {"largeBlobKey": True}, 7: {"rk": True},
             8: auth_param, 9: 1}, source=True)
        verify_attestation(result, challenge)
        auth = AuthenticatorData(result[2])
        descriptor = {"type": "public-key", "id": auth.credential_data.credential_id}
        # A successful presence-authorized MC consumes MC/GA permissions.
        checks.fresh_nfc_presence()
        if wire.kind == "nfc":
            public, secret = protocol.encapsulate(
                checks.ctap(f"boundary-assertion-agreement-{target}", 6, {1: 1, 2: 2})[1])
            hashed = protocol.encrypt(secret, hashlib.sha256(pin).digest()[:16])
        boundary_token = protocol.decrypt(secret, checks.ctap(f"boundary-assertion-token-{target}", 6,
            {1: 1, 2: 9, 3: public, 6: hashed, 9: 2, 10: boundary_rp})[2])
        auth_param = protocol.authenticate(boundary_token, challenge)
        result = checks.ctap(f"ordinary-response-{target}", 2,
                             {1: boundary_rp, 2: challenge, 3: [descriptor],
                              4: {"largeBlobKey": True}, 6: auth_param, 7: 1}, source=target > BUFFER_CHUNK)
        assert len(cbor.encode(result)) + 1 == target
        verify_credential(auth.credential_data.public_key, result[2] + challenge, result[3])

    if isinstance(wire, Usb):
        # The boundary credentials above supply a second RP for RP_NEXT.
        public, secret = protocol.encapsulate(checks.ctap("rp-agreement", 6, {1: 1, 2: 2})[1])
        hashed = protocol.encrypt(secret, hashlib.sha256(pin).digest()[:16])
        token = protocol.decrypt(secret, checks.ctap("rp-token", 6,
            {1: 1, 2: 9, 3: public, 6: hashed, 9: 4})[2])
        begin = {1: 2, 3: 1, 4: protocol.authenticate(token, b"\x02")}
        first = checks.ctap("rp-first", 10, begin)
        second = checks.ctap("rp-next", 10, {1: 3})
        assert {first[3]["id"], second[3]["id"]} == {rp, boundary_rp}
        checks.ctap("rp-restart", 10, begin)
        assert wire.hid(HID_CBOR, b"\x0a" + cbor.encode({1: 3})) == (HID_CBOR, b"\x30")
        assert checks.command("rp-old-token", 0x10, b"\x0a" + cbor.encode(begin), cla=0x80) == b"\x33"

    # Reselecting closes a partially consumed CTAP response source.
    checks.fresh_nfc_presence()
    checks.command("get-info-abandoned", 0x10, b"\x04", cla=0x80, source=True, limit=1, drain=False)
    checks.select()
    assert wire.transmit(bytes.fromhex("00c0000000")) == (b"", 0x69, 0x86)
    checks.cases.append(dict(case="replacement-closes-source", passed=True))
    return checks.cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-runner", type=Path, required=True)
    parser.add_argument("--transport", choices=("nfc", "ccid", "webusb"), action="append")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    runner = args.rust_runner.resolve()
    report = dict(schema=1, scope="independently verified response-source contracts; not byte-equivalence",
                  fixtures=[dict(path=str(path.relative_to(ROOT)), sha256=digest(path)) for path in (
                      Path(__file__),
                      ROOT / "tests/support/large_blob_vectors.py",
                      ROOT / "tests/card/src/transport.rs",
                      ROOT / "tests/card/src/bin/usb_sessions/portable_webusb.rs")], results=[])
    try:
        for kind in args.transport or ["nfc"]:
            wire = Nfc(runner) if kind == "nfc" else Usb(runner, kind)
            entry = dict(transport=kind, runner=str(runner), runner_sha256=digest(runner), passed=False)
            report["results"].append(entry)
            try:
                entry["cases"] = suite(wire)
                entry["passed"] = True
            except Exception as error:
                entry["error"] = repr(error)
                raise
            finally:
                try:
                    wire.close()
                finally:
                    entry.update(trace=wire.trace, apdus=wire.apdus,
                                 diagnostics=wire.diagnostics, stderr=wire.stderr)
    finally:
        args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({entry["transport"]: len(entry["cases"]) for entry in report["results"]}))


if __name__ == "__main__":
    main()
