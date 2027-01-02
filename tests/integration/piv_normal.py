#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Independent host cryptographic verification of Rust PIV APDUs."""

import argparse
import datetime
import hashlib
import json

import piv_sm2 as sm2
from card_test import Card, connection, fields, tlv
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import (
    ec,
    ed25519,
    ed448,
    mldsa,
    mlkem,
    rsa,
    utils,
    x25519,
    x448,
)
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.x509.oid import NameOID
from key_test import (
    ALICE_PRIVATE_LE,
    ALICE_PUBLIC,
    CURVES,
    chained_import,
    encoding_vectors,
    pubkey,
    verify_p521_digest,
)
from pq_reference import MLKEM512PrivateKey, MLKEM512PublicKey, mldsa_mu

AID = bytes.fromhex("a000000308000010000100")
PIN = b"123456\xff\xff"
KEY = bytes(range(1, 9)) * 3
DEFAULT_ALGORITHMS = bytes.fromhex("01e00516e1531554e3e6e2e5e8e9e4e7")
IDS = [0x11, 0x53, 0x14, 0xE0, 0xE1, 7, 5, 0x16, 0x15]
# ISO 7816 extended case 2: CLA/GET VERSION/P1/P2, zero marker, Le16=1.
CCID_EXTENDED_GET_VERSION = bytes.fromhex("00fd0000000001")


def wire_id(alg):
    if alg in (14, 15):
        return {14: 0xe8, 15: 0xe9}[alg]
    return IDS[alg]

def aes(key, b, decrypt=False):
    cipher = Cipher(algorithms.AES(key), modes.ECB())
    ctx = cipher.decryptor() if decrypt else cipher.encryptor()
    return ctx.update(b) + ctx.finalize()


class Piv(Card):
    hardware = False

    def host_only(self, label):
        """Record unavailable storage inspection/injection without faking a result."""
        if not self.hardware:
            return True
        skipped = self.report.setdefault("host_only_omissions", [])
        if label not in skipped:
            skipped.append(label)
        return False

    def select(self):
        return self.cmd("select_piv", 0xA4, 4, data=AID)

    def verify(self):
        return self.cmd("verify_pin", 0x20, 0, 0x80, PIN, le=None)

    def auth(self, key=KEY):
        encoded = self.cmd("witness", 0x87, 0x0A, 0x9B, tlv(0x7C, tlv(0x80, b"")))
        witness = fields(fields(encoded)[0x7C])[0x80]
        assert len(witness) == 16 and encoded == tlv(0x7C, tlv(0x80, witness))
        challenge = bytes(range(16))
        reply = self.cmd(
            "prove_management",
            0x87,
            0x0A,
            0x9B,
            tlv(0x7C, tlv(0x80, aes(key, witness, True)) + tlv(0x81, challenge) + tlv(0x82, b"")),
        )
        assert reply == tlv(0x7C, tlv(0x82, aes(key, challenge)))

    def public(self, a, slot=0x9A):
        return pubkey(a, fields(self.cmd(f"metadata_alg_{a}", 0xF7, 0, slot))[4])

    def generate(self, a, slot=0x9A, policies=b""):
        reply = self.cmd(
            f"generate_alg_{a}", 0x47, 0, slot, tlv(0xAC, tlv(0x80, bytes([wire_id(a)])) + policies)
        )
        value = fields(reply)[0x7f49]
        assert reply == tlv(0x7f49, value)
        if a == 8:
            assert len(reply) == 140 and reply[:8] == bytes.fromhex("7f49818886818504")
        return pubkey(a, value)

    def import_key(self, a, key, slot=0x9A):
        if a in (5, 6, 7):
            k = key.private_numbers()
            w = key.key_size // 16
            body = b"".join(
                tlv(i + 1, v.to_bytes(w, "big"))
                for i, v in enumerate([k.p, k.q, k.dmp1, k.dmq1, k.iqmp])
            )
        else:
            scalar = (
                key.private_numbers().private_value.to_bytes((key.curve.key_size + 7) // 8, "big")
                if a in CURVES
                else key.private_bytes(
                    serialization.Encoding.Raw,
                    serialization.PrivateFormat.Raw,
                    serialization.NoEncryption(),
                )
            )
            body = tlv(6, scalar)
        self.cmd("import", 0xFE, wire_id(a), slot, body, le=None)

    def ga(self, a, slot, data, tag=0x81, status=0x9000):
        result = self.cmd(
            "private_op",
            0x87,
            wire_id(a),
            slot,
            tlv(0x7C, tlv(0x82, b"") + tlv(tag, data)),
            status=status,
        )
        return fields(fields(result)[0x7C])[0x82] if status == 0x9000 else None

    def get(self, tag, status=0x9000):
        value = tag.to_bytes((tag.bit_length() + 7) // 8, "big")
        return self.cmd("get_object", 0xCB, 0x3F, 0xFF, tlv(0x5C, value), status=status)

    def put(self, tag, value):
        t = tag.to_bytes((tag.bit_length() + 7) // 8, "big")
        self.cmd("put_object", 0xDB, 0x3F, 0xFF, tlv(0x5C, t) + value, le=None)


def exercise(c, a, key):
    c.verify()
    if a in (4, 15):
        peer = (x25519.X25519PrivateKey if a == 4 else x448.X448PrivateKey).generate()
        point = peer.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        assert c.ga(a, 0x9A, point, 0x85) == peer.exchange(key)
    elif a in (5, 6, 7):
        width = key.key_size // 8
        modulus = key.public_numbers().n
        for representative in (42, modulus - 1):
            sig = c.ga(a, 0x9A, representative.to_bytes(width, "big"))
            assert pow(int.from_bytes(sig, "big"), key.public_numbers().e, modulus) == representative
        for representative in (modulus, (1 << (width * 8)) - 1):
            c.ga(a, 0x9A, representative.to_bytes(width, "big"), status=0x6900)
    else:
        msg = bytes(range(256)) if a == 14 else b"Independent PIV verification"
        value = hashlib.sha256(msg).digest() if a in CURVES else msg
        sig = c.ga(a, 0x9A, value)
        if a in CURVES:
            key.verify(sig, value, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        else:
            key.verify(sig, msg)
        if a in CURVES:
            peer = ec.generate_private_key(CURVES[a]())
            point = peer.public_key().public_bytes(
                serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
            )
            assert c.ga(a, 0x9A, point, 0x85) == peer.exchange(ec.ECDH(), key)


def read_in_chunks(c, ins, p1, p2, data, expected):
    result = b""
    while len(result) < len(expected):
        length = min(256, len(expected) - len(result))
        remaining = len(expected) - len(result) - length
        status = 0x9000 if remaining == 0 else 0x6100 + min(remaining, 255)
        part = c.raw("bounded_response_chunk", ins, p1, p2, data, le=256, status=status)
        assert len(part) == length
        result += part
        ins, p1, p2, data = 0xC0, 0, 0, b""
    assert result == expected
    c.raw("completed_response_unavailable", 0xC0, le=256, status=0x6986)


def unauthenticated_queries(c):
    c.select()
    c.cmd("queries_without_pin", 0x20, 0, 0x80, le=None, status=0x63C3)
    version = c.raw("version_full", 0xFD, le=256)
    assert len(version) == 3
    assert c.raw("version_without_le", 0xFD, status=0x6103) == b""
    assert c.raw("version_after_absent_le", 0xC0, le=256) == version
    first = c.raw("version_first_byte", 0xFD, le=1, status=0x6102)
    last = c.raw("version_remaining", 0xC0, le=256)
    assert len(first) == 1 and first + last == version
    c.raw("version_no_more_data", 0xC0, le=256, status=0x6986)
    for length in (256, 32):
        assert len(c.raw("unauthenticated_random", 0x84, le=length)) == length
    c.raw("random_invalid_p1", 0x84, 1, le=32, status=0x6A86)
    c.raw("random_with_data", 0x84, data=b"x", le=32, status=0x6700)
    assert c.raw("random_without_le", 0x84, status=0x6700) == b""
    answer, a, b = c.wire.transmit(bytes.fromhex("00840000000101"))
    assert not answer and (a, b) == (0x67, 0)
    c.cmd("queries_do_not_grant_pin", 0x20, 0, 0x80, le=None, status=0x63C3)


def authentication(c):
    c.select()
    c.cmd("pin_status", 0x20, 0, 0x80, le=None, status=0x63C3)
    assert c.get(0x7E)[:2] == b"\x7e\x12"
    assert len(c.get(0x5FC107)) == 53 and len(c.get(0x5FC102)) == 61
    c.cmd("unauthorized_generate", 0x47, 0, 0x9A, tlv(0xAC, tlv(0x80, b"\x11")), status=0x6982)
    challenge = fields(
        fields(c.cmd("external_challenge", 0x87, 0, 0x9B, tlv(0x7C, tlv(0x81, b""))))[0x7C]
    )[0x81]
    proof = tlv(0x7C, tlv(0x82, aes(KEY, challenge)))
    c.cmd("external_authenticate", 0x87, 0, 0x9B, proof, le=None)
    c.cmd("external_replay_rejected", 0x87, 0, 0x9B, proof, status=0x6982)
    c.auth()
    c.verify()
    c.select()
    c.cmd("reselect_preserves_pin", 0x20, 0, 0x80, le=None)


def directory_and_move(c):
    public = c.generate(0)
    c.cmd("directory_import", 0xFE, 0x14, 0x82,
          tlv(6, bytes(47) + b"\x01") + tlv(0xAA, b"\x03") + tlv(0xAB, b"\x03"), le=None)
    certificate = tlv(0x53, b"\xa5")
    c.put(0x5FC10A, certificate)
    c.put(0x5FC10B, b"")
    c.put(0x5FC10D, certificate)
    assert c.cmd("sparse_directory", 0xF7, 1, 0) == bytes.fromhex(
        "0101010212 9a0111010201 9c0200000000 820314020303")
    for p1, p2, data, status in ((1, 1, b"", 0x6A86), (2, 0, b"", 0x6A86), (1, 0, b"x", 0x6700)):
        c.cmd("invalid_directory", 0xF7, p1, p2, data, status=status)
    c.cmd("remove_directory_import", 0xF6, 0xFF, 0x82)
    c.put(0x5FC105, certificate)
    c.wire.command("RESET")
    c.select()
    c.cmd("unauthorized_delete", 0xF6, 0xFF, 0x9A, status=0x6982)
    c.auth()
    for to, source, data, status in (
        (0xFF, 0x9A, b"x", 0x6700), (0xFF, 0x9B, b"", 0x6A86),
        (0x9B, 0x9A, b"", 0x6A86), (0x9C, 0x9D, b"", 0x6A88),
        (0x9A, 0x9A, b"", 0x6A80),
    ):
        c.cmd("invalid_move", 0xF6, to, source, data, status=status)
    c.generate(0, 0x9C)
    c.cmd("occupied_destination", 0xF6, 0x9C, 0x9A, status=0x6A80)
    c.cmd("clear_destination", 0xF6, 0xFF, 0x9C)
    if c.host_only("zero-length PIV key record"):
        # 9C has a certificate. A corrupt key must not look like a certificate-only slot.
        signature_record = 0x12
        c.wire.command(f"RECORD {signature_record} ")
        c.cmd("invalid_directory_key", 0xF7, 1, 0, status=0x6900)
        c.cmd("move_over_empty_record", 0xF6, 0x9C, 0x9A, status=0x6900)
        assert c.wire.command(f"SIZE {signature_record}") == bytes(4)
        c.cmd("delete_corrupt_key", 0xF6, 0xFF, 0x9C)
        assert c.get(0x5FC10A) == certificate
    c.cmd("move_to_signature", 0xF6, 0x9C, 0x9A)
    c.wire.command("RESET")
    c.select()
    c.cmd("move_source_stays_absent", 0xF7, 0, 0x9A, status=0x6A88)
    c.verify()
    digest = hashlib.sha256(b"moved key after reset").digest()
    public.verify(c.ga(0, 0x9C, digest), digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    c.auth()
    c.cmd("move_to_retired", 0xF6, 0x95, 0x9C)
    c.cmd("move_from_retired", 0xF6, 0x9D, 0x95)
    c.cmd("delete_moved_key", 0xF6, 0xFF, 0x9D)
    assert c.get(0x5FC105) == certificate
    slots = [0x9A, 0x9C, 0x9D, 0x9E] + list(range(0x82, 0x96))
    tags = [0x5FC105, 0x5FC10A, 0x5FC10B, 0x5FC101] + list(range(0x5FC10D, 0x5FC121))
    for tag in tags:
        c.put(tag, certificate)
    expected = b"".join(bytes([slot, 2, 0, 0, 0, 0]) for slot in slots)
    assert c.raw("full_directory", 0xF7, 1, 0, le=256) == bytes.fromhex("0101010290") + expected
    for tag in tags:
        c.put(tag, b"\x53\x00")


def invalid_startup_configuration(c):
    if not c.host_only("invalid startup configuration injection"):
        return
    public = c.generate(0)
    certificate = tlv(0x53, b"persistent certificate sentinel")
    c.put(0x5FC105, certificate)
    metadata = c.cmd("before_config_corruption", 0xF7, 0, 0x9A)
    c.wire.command("CORRUPT 16 0 2")  # enabled=3 is not a valid stored mapping.
    assert c.wire.command("TRY_RESET") != bytes(4)
    c.wire.command("CORRUPT 16 0 2")
    c.wire.command("RESET")
    c.select()
    assert c.cmd("key_survives_invalid_config", 0xF7, 0, 0x9A) == metadata
    assert c.get(0x5FC105) == certificate
    c.verify()
    digest = hashlib.sha256(b"key survives failed installation").digest()
    public.verify(c.ga(0, 0x9A, digest), digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    c.auth()
    c.cmd("remove_startup_test_key", 0xF6, 0xFF, 0x9A)
    c.put(0x5FC105, b"\x53\x00")


def host_managed_objects(c):
    printed = bytes.fromhex("531c881a8918") + KEY
    admin = bytes.fromhex("53058003810103")
    if c.host_only("internal record sizes"):
        management_size = c.wire.command("SIZE 15")
    c.put(0x5FC109, printed)
    c.put(0x5FFF00, admin)
    if c.host_only("internal record sizes"):
        assert c.wire.command("SIZE 15") == management_size
    c.wire.command("RESET")
    c.select()
    assert c.get(0x5FFF00) == admin
    c.get(0x5FC109, status=0x6982)
    put = bytes.fromhex("5c035fc1055301aa")
    for verified in (False, True):
        if verified:
            c.verify()
        c.cmd("pin_does_not_grant_management", 0xDB, 0x3F, 0xFF, put, status=0x6982)
        c.get(0x5FC105, status=0x6A82)
        if c.host_only("internal record sizes"):
            assert c.wire.command("SIZE 42") == b"\xff" * 4
    assert c.get(0x5FC109) == printed
    assert c.raw("bounded_printed_read", 0xCB, 0x3F, 0xFF,
                 bytes.fromhex("5c035fc109"), le=256) == printed
    # Host-managed printed/admin objects never replace the AES management key.
    c.auth()
    c.put(0x5FC105, bytes.fromhex("5301aa"))
    if c.host_only("internal record sizes"):
        assert c.wire.command("SIZE 42") == (3).to_bytes(4, "big")
    c.put(0x5FC105, bytes.fromhex("5300"))
    c.get(0x5FC105, status=0x6A82)
    if c.host_only("internal record sizes"):
        assert c.wire.command("SIZE 42") == b"\xff" * 4


def management_rotation(c):
    metadata = c.cmd("management_default_metadata", 0xF7, 0, 0x9B)
    assert metadata == bytes.fromhex("01010a02020001050101")
    c.cmd("signature_key_absent", 0xF7, 0, 0x9C, status=0x6A88)
    new_key = bytes.fromhex("101112131415161720212223242526273031323334353637")
    body = bytes.fromhex("0a9b18") + new_key
    c.cmd("management_touch_required", 0xFF, 0xFF, 0xFE, body, le=None)
    assert c.cmd("management_touch_metadata", 0xF7, 0, 0x9B) == bytes.fromhex("01010a02020002050100")
    c.cmd("management_invalid_touch_selector", 0xFF, 0xFF, 0xFD, body, status=0x6A86)
    c.cmd("management_touch_disabled", 0xFF, 0xFF, 0xFF, body, le=None)
    assert c.cmd("management_rotated_metadata", 0xF7, 0, 0x9B) == bytes.fromhex("01010a02020001050100")
    c.wire.command("RESET")
    c.select()
    c.auth(new_key)
    for algorithm in (3, 8, 0x0C):
        c.cmd("unsupported_management_algorithm", 0x87, algorithm, 0x9B,
              tlv(0x7C, tlv(0x81, b"")), status=0x6A86)
    c.auth(new_key)
    c.cmd("restore_management", 0xFF, 0xFF, 0xFF, bytes.fromhex("0a9b18") + KEY, le=None)
    c.auth()
    c.verify()


def algorithm_configuration(c):
    c.wire.command("RESET")
    c.select()
    expected = DEFAULT_ALGORITHMS
    assert c.cmd("public_algorithm_configuration", 0xEE, 1, 0) == expected
    c.cmd("unauthorized_algorithm_write", 0xEE, 2, 0, expected, le=None, status=0x6982)
    c.auth()
    c.cmd("write_default_algorithms", 0xEE, 2, 0, expected, le=None)
    for index, value in ((13, 0xE8), (9, 0xE3), (10, 0xE5), (11, 0xE4), (14, 0xE7), (15, 0xE2),
                         (1, 0xFF), (1, 0x11), (1, 0x03)):
        invalid = bytearray(expected)
        invalid[index] = value
        c.cmd("reject_conflicting_algorithm", 0xEE, 2, 0, bytes(invalid),
              le=None, status=0x6A80)
        assert c.cmd("failed_write_preserves_algorithms", 0xEE, 1, 0) == expected
    disabled = bytes([0]) + expected[1:]
    c.cmd("disable_algorithm_extensions", 0xEE, 2, 0, disabled, le=None)
    for index, value in ((11, 0xE4), (10, 0x03), (1, 0xFF), (1, 0x11)):
        invalid = bytearray(disabled)
        invalid[index] = value
        c.cmd("disabled_mapping_still_validated", 0xEE, 2, 0, bytes(invalid),
              le=None, status=0x6A80)
        assert c.cmd("invalid_disabled_mapping_preserved", 0xEE, 1, 0) == disabled
    c.cmd("disabled_small_pq_generate", 0x47, 0, 0x9A,
          tlv(0xAC, tlv(0x80, b"\xe2")), status=0x6A80)
    c.cmd("restore_enabled_algorithms", 0xEE, 2, 0, expected, le=None)
    c.wire.command("RESET")
    c.select()
    assert c.cmd("public_algorithms_after_write", 0xEE, 1, 0) == expected
    c.cmd("reset_revokes_algorithm_write", 0xEE, 2, 0, expected, le=None, status=0x6982)
    c.auth()
    c.verify()


def retry_configuration(c):
    c.wire.command("RESET")
    c.select()
    c.auth()
    c.cmd("retry_limits_need_pin", 0xFA, 4, 5, status=0x6982)
    c.verify()
    for pin, puk in ((0, 5), (11, 5), (4, 16)):
        c.cmd("invalid_retry_limits", 0xFA, pin, puk, status=0x6A86)
    c.cmd("retry_limits_reject_data", 0xFA, 4, 5, b"x", status=0x6700)
    c.cmd("set_distinct_retry_limits", 0xFA, 4, 5)
    for reference, limit in ((0x80, 4), (0x81, 5)):
        metadata = fields(c.cmd("retry_limit_metadata", 0xF7, 0, reference))
        assert metadata[5] == b"\x01" and metadata[6] == bytes([limit, limit])
    c.cmd("retry_limits_revoke_pin", 0x20, 0, 0x80, status=0x63C4)
    c.cmd("retry_wrong_pin_charged", 0x20, 0, 0x80, b"000000\xff\xff", status=0x63C3)
    c.verify()
    c.cmd("retry_limits_need_management", 0xFA, 4, 5, status=0x6982)
    c.auth()
    if c.host_only("retry record write failure"):
        c.wire.command("FAIL_WRITE 14")
        c.cmd("retry_limit_commit_failure", 0xFA, 6, 7, status=0x6900)
        c.cmd("failed_retry_write_revokes_management", 0xFA, 6, 7, status=0x6982)
        c.auth()
        c.cmd("failed_retry_write_revokes_pin", 0xFA, 6, 7, status=0x6982)
        c.cmd("failed_retry_cache_unavailable", 0x20, 0, 0x80, PIN, status=0x6900)
        c.wire.command("RESET")
        c.select()
        for reference, limit in ((0x80, 4), (0x81, 5)):
            assert fields(c.cmd("failed_retry_write_preserves_limits", 0xF7, 0, reference))[6] == bytes([limit, limit])
    c.auth()
    c.verify()
    c.cmd("maximum_retry_limits", 0xFA, 10, 15)
    assert fields(c.cmd("maximum_retry_metadata", 0xF7, 0, 0x80))[6] == b"\x0a\x0a"
    c.auth()
    c.verify()
    c.cmd("restore_retry_limits", 0xFA, 3, 3)
    c.auth()
    c.verify()


def object_capacity(c):
    for tag, record in [(0x5FC10D, 46), (0x5FC10E, 47), (0x5FC10F, 48), (0x5FC120, 65)]:
        if c.host_only("internal record sizes"):
            assert c.wire.command(f"SIZE {record}") == b"\xff" * 4
        c.put(tag, bytes.fromhex("530155"))
        if c.host_only("internal record sizes"):
            assert c.wire.command(f"SIZE {record}") == (3).to_bytes(4, "big")
        assert c.get(tag) == bytes.fromhex("530155")
        c.put(tag, b"\x53\x00")
    certificate = tlv(0x53, bytes(0xC0 + (i & 0x3F) for i in range(6564)))
    c.raw("certificate_first_put", 0xDB, 0x3F, 0xFF,
          bytes.fromhex("5c035fc105") + certificate[:204], cla=0x10)
    for offset in range(204, len(certificate), 200):
        chunk = certificate[offset:offset + 200]
        c.raw("certificate_next_put", 0xDB, 0x3F, 0xFF, chunk,
              cla=0 if offset + len(chunk) == len(certificate) else 0x10)
    read_in_chunks(c, 0xCB, 0x3F, 0xFF, bytes.fromhex("5c035fc105"), certificate)
    assert len(certificate) == 6568 and c.get(0x5FC105) == certificate
    c.cmd("certificate_over_capacity", 0xDB, 0x3F, 0xFF,
          bytes.fromhex("5c035fc105") + certificate + b"\0", status=0x6700)
    assert c.get(0x5FC105) == certificate
    c.put(0x5FC105, b"\x53\x00")
    tags = [0x5FC102, 0x5FC103, 0x5FC106, 0x5FC107, 0x5FC108, 0x5FC109, 0x5FC10C, 0x5FC121]
    value = tlv(0x53, bytes(i % 256 for i in range(3036)))
    assert len(value) == 3040
    for tag, record in zip(tags, range(67, 75)):
        c.put(tag, value)
        assert c.get(tag) == value
        if c.host_only("internal record sizes"):
            assert c.wire.command(f"SIZE {record}") == (3040).to_bytes(4, "big")
    c.cmd("data_object_over_capacity", 0xDB, 0x3F, 0xFF,
          bytes.fromhex("5c035fc106") + value + b"\0", status=0x6700)
    assert c.get(0x5FC106) == value
    for tag in (0x5FC109, 0x5FC121):
        c.raw("small_first_object_fragment", 0xDB, 0x3F, 0xFF,
              tlv(0x5C, tag.to_bytes(3, "big")) + bytes.fromhex("5303aa"), cla=0x10)
        c.raw("last_object_fragment", 0xDB, 0x3F, 0xFF, bytes.fromhex("bbcc"))
        assert c.get(tag) == bytes.fromhex("5303aabbcc")
    for size in (64, 80, 30):
        value = bytes(range(5, 5 + size))
        c.put(0x5FC109, value)
        assert c.get(0x5FC109) == value
        if c.host_only("internal record sizes"):
            assert c.wire.command("SIZE 72") == size.to_bytes(4, "big")
    value = bytes((0x85 + i) % 256 for i in range(128))
    c.put(0x5FFF00, value)
    c.cmd("admin_object_over_capacity", 0xDB, 0x3F, 0xFF,
          bytes.fromhex("5c035fff00") + bytes(129), status=0x6700)
    assert c.get(0x5FFF00) == value
    for tag, value in [(0x5FC106, bytes.fromhex("53021122")), (0x5FC10C, bytes.fromhex("530133"))]:
        c.put(tag, value)
        assert c.get(tag) == value


def objects(c):
    for tag in [0x5FC105, 0x5FC10D, 0x5FC120, 0x5FC109, 0x5FFF00]:
        value = tlv(0x53, bytes(i % 256 for i in range(120 if tag == 0x5FFF00 else 2700)))
        c.put(tag, value)
        assert c.get(tag) == value
    c.put(0x5FC105, b"\x53\x00")
    c.get(0x5FC105, status=0x6A82)


def classic_keys(c):
    raw_private = {3: ed25519.Ed25519PrivateKey, 4: x25519.X25519PrivateKey,
                   14: ed448.Ed448PrivateKey, 15: x448.X448PrivateKey}
    for a in (*range(9), 14, 15):
        public = c.generate(a)
        metadata = fields(c.cmd("generated_algorithm_metadata", 0xF7, 0, 0x9A))
        assert metadata[1] == bytes([wire_id(a)])
        assert metadata[2] == b"\x02\x01" and metadata[3] == b"\x01"
        exercise(c, a, public)
        key = (
            rsa.generate_private_key(public_exponent=65537, key_size=2048 + (a - 5) * 1024)
            if a in (5, 6, 7)
            else (
                ec.generate_private_key(CURVES[a]())
                if a in CURVES
                else raw_private[a].generate()
            )
        )
        c.import_key(a, key)
        exercise(c, a, c.public(a))
        assert c.public(a).public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        ) == key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )


def container_names(c):
    c.generate(0)
    c.generate(0, 0x95)
    c.generate(2, 0xF9)
    name = bytes.fromhex("41002d4e3dd800de")
    assert c.cmd("initial_name_empty", 0xF5, 0, 0x9A) == b""
    c.wire.command("RESET")
    c.select()
    c.cmd("name_write_requires_management", 0xF5, 1, 0x9A, name, status=0x6982)
    c.auth()
    for value in (b"A", bytes(2), bytes.fromhex("00d8"), bytes.fromhex("00dc"),
                  bytes.fromhex("00d84100"), b"X\0" * 40):
        c.cmd("invalid_container_name", 0xF5, 1, 0x9A, value, status=0x6A80)
    maximum = b"X\0" * 39
    c.cmd("maximum_container_name", 0xF5, 1, 0x9A, maximum)
    assert c.cmd("maximum_name_read", 0xF5, 0, 0x9A) == maximum
    c.cmd("unicode_container_name", 0xF5, 1, 0x9A, name)
    for slot in (0x95, 0xF9):
        c.cmd("duplicate_container_name", 0xF5, 1, slot, name, status=0x6A80)
    c.wire.command("RESET")
    c.select()
    assert c.cmd("persistent_container_name", 0xF5, 0, 0x9A) == name
    c.auth()
    before = c.cmd("named_key_metadata", 0xF7, 0, 0x9A)
    if c.host_only("container name and key write failures"):
        for replacement in (maximum, b""):
            c.wire.command("FAIL_WRITE 17")
            c.cmd("idempotent_name_needs_no_write", 0xF5, 1, 0x9A, name)
            c.cmd("name_commit_failure", 0xF5, 1, 0x9A, replacement, status=0x6900)
            assert c.cmd("failed_name_preserved", 0xF5, 0, 0x9A) == name
            assert c.cmd("failed_name_keeps_key", 0xF7, 0, 0x9A) == before
        c.wire.command("FAIL_WRITE 17")
        c.cmd("failed_named_key_generation", 0x47, 0, 0x9A,
              bytes.fromhex("ac03800111"), status=0x6900)
        assert c.cmd("failed_generation_keeps_name", 0xF5, 0, 0x9A) == name
        assert c.cmd("failed_generation_keeps_key", 0xF7, 0, 0x9A) == before
    old_public = c.public(0)
    exercise(c, 0, old_public)
    imported = tlv(6, bytes(31) + b"\x01")
    c.raw("named_import_first", 0xFE, 0x11, 0x9A, imported[:17], cla=0x10)
    c.raw("named_import_truncated", 0xFE, 0x11, 0x9A, imported[17:-1], status=0x6700)
    assert c.cmd("truncated_import_keeps_name", 0xF5, 0, 0x9A) == name
    assert c.cmd("truncated_import_keeps_key", 0xF7, 0, 0x9A) == before
    c.cmd("named_import_success", 0xFE, 0x11, 0x9A, imported)
    assert c.cmd("import_clears_name", 0xF5, 0, 0x9A) == b""
    exercise(c, 0, ec.derive_private_key(1, ec.SECP256R1()).public_key())
    c.cmd("rename_before_generate", 0xF5, 1, 0x9A, name)
    c.generate(0)
    assert c.cmd("generation_clears_name", 0xF5, 0, 0x9A) == b""
    c.cmd("remove_name_test_retired_key", 0xF6, 0xFF, 0x95)


def custom_p521(c):
    config = c.cmd("read_before_p521_mapping", 0xEE, 1, 0)
    custom = bytearray(config)
    custom[6] = 0x55
    if c.host_only("algorithm mapping write failures"):
        c.wire.command("FAIL_WRITE 16")
        c.cmd("unchanged_mapping_reports_failure", 0xEE, 2, 0, config, le=None, status=0x6900)
        assert c.cmd("failed_mapping_preserves_cache", 0xEE, 1, 0) == config
        c.auth()
        c.wire.command("FAIL_WRITE 16")
        c.cmd("changed_mapping_reports_failure", 0xEE, 2, 0, bytes(custom), le=None, status=0x6900)
        assert c.cmd("failed_changed_mapping_preserves_cache", 0xEE, 1, 0) == config
        c.auth()
    c.cmd("custom_p521_mapping", 0xEE, 2, 0, bytes(custom), le=None)
    reply = c.cmd("custom_p521_generate", 0x47, 0, 0x9A,
                  bytes.fromhex("ac09800155aa0102ab0101"))
    assert len(reply) == 140 and reply[:8] == bytes.fromhex("7f49818886818504")
    metadata = fields(c.cmd("custom_p521_metadata", 0xF7, 0, 0x9A))
    assert metadata[1] == b"\x55" and metadata[2] == b"\x02\x01"
    public = pubkey(8, fields(reply)[0x7F49])
    c.verify()
    digest = hashlib.sha512(b"custom P-521 mapping").digest()
    full = bytes([0x80]) + bytes(range(1, 66))
    for value in (digest, full[:-1], full, full[:-1] + bytes([full[-1] ^ 0x7F])):
        answer = c.cmd("custom_p521_sign", 0x87, 0x55, 0x9A,
                       tlv(0x7C, tlv(0x82, b"") + tlv(0x81, value)))
        signature = fields(fields(answer)[0x7C])[0x82]
        if len(value) >= 65:
            verify_p521_digest(public, signature, value)
        else:
            public.verify(signature, value, ec.ECDSA(utils.Prehashed(hashes.SHA512())))
    c.cmd("restore_p521_mapping", 0xEE, 2, 0, config, le=None)


def import_boundary_regressions(c):
    private = ec.generate_private_key(ec.SECP256R1())
    c.import_key(0, private)
    before = c.cmd("import_baseline", 0xf7, 0, 0x9a)
    for algorithm in (0x08, 0x0c, 0xff):
        c.cmd("invalid_public_algorithm", 0x47, 0, 0x9a,
              tlv(0xac, tlv(0x80, bytes([algorithm]))), status=0x6a80)
        assert c.cmd("failed_generate_keeps_key", 0xf7, 0, 0x9a) == before
    c.cmd("empty_rsa_component", 0xfe, 0x16, 0x9a, bytes.fromhex("0100a5"), status=0x6a80)
    c.cmd("oversized_rsa_component", 0xfe, 0x16, 0x9a, bytes.fromhex("01820101a5"), status=0x6a80)
    c.cmd("completed_rsa_component", 0xfe, 0x16, 0x9a, bytes.fromhex("0101a5a5"), status=0x6a80)
    scalar = private.private_numbers().private_value.to_bytes(32, "big")
    for tail in (b"\xaa", b"\xaa\x01", b"\xab", b"\xab\x01"):
        c.cmd("truncated_generation_policy", 0x47, 0, 0x9a,
              tlv(0xac, tlv(0x80, b"\x11") + tail), status=0x6700)
        c.cmd("truncated_import_policy", 0xfe, 0x11, 0x9a,
              tlv(6, scalar) + tail, status=0x6700)
        assert c.cmd("failed_import_keeps_policy_and_key", 0xf7, 0, 0x9a) == before
    exercise(c, 0, private.public_key())


def invalid_private_inputs(c):
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    c.import_key(5, private)
    before = c.cmd("rsa_validation_baseline", 0xF7, 0, 0x9A)
    numbers = private.private_numbers()
    components = [numbers.p, numbers.q, numbers.dmp1, numbers.dmq1, numbers.iqmp]
    for index, replacement in ((2, numbers.dmp1 ^ 0x55), (1, numbers.p)):
        changed = components.copy()
        changed[index] = replacement
        body = b"".join(tlv(i + 1, value.to_bytes(128, "big")) for i, value in enumerate(changed))
        c.cmd("reject_inconsistent_crt_import", 0xFE, 7, 0x9A, body, status=0x6A80)
        assert c.cmd("invalid_crt_keeps_key", 0xF7, 0, 0x9A) == before
    exercise(c, 5, private.public_key())
    if c.host_only("stored CRT corruption"):
        # Compact record: header6, exponent4, p128, q128, then dp128.
        c.wire.command("CORRUPT 17 361 85")
        answer = c.cmd("reject_corrupt_stored_crt", 0x87, 7, 0x9A,
                       tlv(0x7C, tlv(0x82, b"") + tlv(0x81, (42).to_bytes(256, "big"))),
                       status=0x6900)
        assert answer == b""
        c.wire.command("CORRUPT 17 361 85")
        exercise(c, 5, private.public_key())

    private = ec.derive_private_key(1, ec.SECP256R1())
    c.import_key(0, private)
    c.verify()
    point = private.public_key().public_bytes(serialization.Encoding.X962,
                                             serialization.PublicFormat.UncompressedPoint)
    off_curve = point[:-1] + bytes([point[-1] ^ 1])
    prime = bytes.fromhex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff")
    out_of_field = b"\x04" + prime + point[33:]
    for invalid in (off_curve, out_of_field):
        answer = c.cmd("reject_invalid_ecdh_peer", 0x87, 0x11, 0x9A,
                       tlv(0x7C, tlv(0x82, b"") + tlv(0x85, invalid)), status=0x6900)
        assert answer == b""
    exercise(c, 0, private.public_key())


def encoding_regressions(c):
    for algorithm, private, expected in encoding_vectors():
        c.import_key(algorithm, private)
        metadata = c.cmd("fixed_public_encoding", 0xf7, 0, 0x9a)
        assert fields(metadata)[4] == expected
        if algorithm == 7:
            assert len(metadata) == 536
            assert metadata[:18] == bytes.fromhex("010116020202010301020482020a81820200")
            assert metadata[-6:] == bytes.fromhex("820400010001")
            read_in_chunks(c, 0xF7, 0, 0x9A, b"", metadata)
        exercise(c, algorithm, private.public_key())
    chained_import(c, 0xfe, IDS[4], 0x9a, tlv(8, ALICE_PRIVATE_LE), 5)
    assert fields(c.cmd("alice_public_encoding", 0xf7, 0, 0x9a))[4] == bytes.fromhex("8620") + ALICE_PUBLIC
    exercise(c, 4, x25519.X25519PrivateKey.from_private_bytes(ALICE_PRIVATE_LE).public_key())
    for seed in (bytes(32), bytes([255]) * 32, bytes(i * 2 + 1 for i in range(32)), bytes(i * 3 + 1 for i in range(32))):
        c.cmd("mldsa_fixed_seed", 0xfe, 0xe3, 0x9a, tlv(9, seed))
        public = mldsa.MLDSA65PrivateKey.from_seed_bytes(seed).public_key().public_bytes_raw()
        expected = bytes.fromhex("878207a0") + public
        assert len(public) == 1952
        for _ in range(2):
            assert fields(c.cmd("mldsa_fixed_encoding", 0xf7, 0, 0x9a))[4] == expected


def pq_keys(c):
    for alg, cls, private_cls, size, seed_tag, public_size, signature_size in [
        (0xE2, mldsa.MLDSA44PublicKey, mldsa.MLDSA44PrivateKey, 32, 9, 1312, 2420),
        (0xE3, mldsa.MLDSA65PublicKey, mldsa.MLDSA65PrivateKey, 32, 9, 1952, 3309),
        (0xE4, mldsa.MLDSA87PublicKey, mldsa.MLDSA87PrivateKey, 32, 9, 2592, 4627),
        (0xE5, MLKEM512PublicKey, MLKEM512PrivateKey, 64, 10, 800, 0),
        (0xE6, mlkem.MLKEM768PublicKey, mlkem.MLKEM768PrivateKey, 64, 10, 1184, 0),
        (0xE7, mlkem.MLKEM1024PublicKey, mlkem.MLKEM1024PrivateKey, 64, 10, 1568, 0),
    ]:
        for imported in [False, True]:
            if imported:
                c.cmd("pq_import", 0xFE, alg, 0x9A, tlv(seed_tag, bytes(range(size))), le=None)
                encoded = fields(c.cmd("pq_metadata", 0xF7, 0, 0x9A))[4]
            else:
                encoded = fields(
                    c.cmd(
                        f"pq_generate_{alg:02x}", 0x47, 0, 0x9A, tlv(0xAC, tlv(0x80, bytes([alg])))
                    )
                )[0x7F49]
            metadata = fields(c.cmd("pq_algorithm_origin", 0xF7, 0, 0x9A))
            assert metadata[1] == bytes([alg]) and metadata[3] == bytes([2 if imported else 1])
            assert metadata[4] == encoded
            if c.host_only("internal record sizes"):
                # Discriminator, seed and the six-byte unnamed footer.
                assert c.wire.command("SIZE 17") == (1 + size + 6).to_bytes(4, "big")
            public_tag = 0x87 if signature_size else 0x88
            raw_public = fields(encoded)[public_tag]
            assert len(raw_public) == public_size and encoded == tlv(public_tag, raw_public)
            public = cls.from_public_bytes(raw_public)
            c.verify()
            if imported:
                private = private_cls.from_seed_bytes(bytes(range(size)))
                assert private.public_key().public_bytes_raw() == public.public_bytes_raw()
            if seed_tag == 9:
                for message in [b"", bytes(range(256)) * 20]:
                    answer = c.cmd(
                        "pq_sign", 0x87, alg, 0x9A, tlv(0x7C, tlv(0x82, b"") + tlv(0x81, message))
                    )
                    signature = fields(fields(answer)[0x7C])[0x82]
                    assert len(signature) == signature_size
                    public.verify(signature, message)
                if imported:
                    pq_sign_modes(c, alg, public)
            else:
                shared, ciphertext = public.encapsulate()
                if imported:
                    c.raw("pq_reject_legacy_ciphertext_tag", 0x87, alg, 0x9A,
                          tlv(0x7C, tlv(0x82, b"") + tlv(0x81, ciphertext))[:80],
                          cla=0x10, status=0x6A80)
                answer = c.cmd(
                    "pq_decaps", 0x87, alg, 0x9A, tlv(0x7C, tlv(0x82, b"") + tlv(0x86, ciphertext))
                )
                assert fields(fields(answer)[0x7C])[0x82] == shared
                changed = bytearray(ciphertext)
                changed[42] ^= 1
                expected = private.decapsulate(bytes(changed)) if imported else None
                results = []
                for _ in range(2):
                    answer = c.cmd(
                        "pq_implicit_rejection",
                        0x87,
                        alg,
                        0x9A,
                        tlv(0x7C, tlv(0x82, b"") + tlv(0x86, bytes(changed))),
                    )
                    results.append(fields(fields(answer)[0x7C])[0x82])
                assert (
                    results[0] == results[1]
                    and results[0] != shared
                    and (expected is None or results[0] == expected)
                )


def pq_sign_modes(c, alg, public):
    message = bytes(range(256)) * 2
    response = tlv(0x82, b"")
    for n in (0, 1, 127, 128, 255):
        context = bytes(range(n))
        body = tlv(0x7C, response + tlv(0x87, context) + tlv(0x81, message))
        signature = fields(fields(c.cmd("pq_context_sign", 0x87, alg, 0x9A, body))[0x7C])[0x82]
        public.verify(signature, message, context=context)
    mu = mldsa_mu(public, message, context)
    body = tlv(0x7C, response + tlv(0x88, mu))
    for start, end in ((0, 5), (5, 6), (6, 37)):
        c.raw("pq_mu_fragment", 0x87, alg, 0x9A, body[start:end], cla=0x10)
    signature = fields(fields(c.cmd("pq_mu_sign", 0x87, alg, 0x9A, body[37:]))[0x7C])[0x82]
    public.verify_mu(signature, mu)
    public.verify(signature, message, context=context)
    for fields_bytes in (tlv(0x88, mu[:-1]), tlv(0x88, mu + b"\x00"),
                         tlv(0x88, mu) + tlv(0x81, b""),
                         tlv(0x87, b"a") + tlv(0x87, b"b") + tlv(0x81, b""),
                         tlv(0x87, b""), tlv(0x81, b"") + tlv(0x87, b"c")):
        c.cmd("pq_invalid_sign_mode", 0x87, alg, 0x9A, tlv(0x7C, response + fields_bytes),
              status=0x6A80)
    c.cmd("pq_truncated_mu", 0x87, alg, 0x9A, body[:-1], status=0x6700)
    oversized_context = tlv(0x7C, response + tlv(0x87, bytes(256)) + tlv(0x81, b""))
    c.raw("pq_context_too_long", 0x87, alg, 0x9A, oversized_context[:80],
          cla=0x10, status=0x6A80)


def pq_seed_lifecycle(c):
    config = c.cmd("read_before_custom_pq", 0xEE, 1, 0)
    custom = bytearray(config)
    custom[8:12] = bytes([0x56, 0x57, 0x58, 0x59])
    custom[14:16] = bytes([0x5A, 0x5B])
    c.cmd("custom_pq_mapping", 0xEE, 2, 0, bytes(custom))
    for algorithm, tag, size, base, cls in (
        (0x56, 9, 32, 0x80, mldsa.MLDSA65PrivateKey),
        (0x57, 10, 64, 0x40, mlkem.MLKEM768PrivateKey),
        (0x58, 9, 32, 0x60, mldsa.MLDSA44PrivateKey),
        (0x59, 10, 64, 0x20, MLKEM512PrivateKey),
        (0x5A, 9, 32, 0xA0, mldsa.MLDSA87PrivateKey),
        (0x5B, 10, 64, 0x60, mlkem.MLKEM1024PrivateKey),
    ):
        seed = bytes(range(base, base + size))
        body = tlv(tag, seed)
        private = cls.from_seed_bytes(seed)
        c.cmd("custom_pq_import", 0xFE, algorithm, 0x9A, body)
        before = c.cmd("custom_pq_import_metadata", 0xF7, 0, 0x9A)
        meta = fields(before)
        assert meta[1] == bytes([algorithm]) and meta[3] == b"\x02"
        public_tag = 0x87 if tag == 9 else 0x88
        assert fields(meta[4])[public_tag] == private.public_key().public_bytes_raw()
        c.cmd("pq_seed_explicit_policy", 0xFE, algorithm, 0x94,
              body + bytes.fromhex("aa0103ab0102"))
        assert fields(c.cmd("pq_seed_policy_metadata", 0xF7, 0, 0x94))[2] == b"\x03\x02"
        c.cmd("delete_pq_policy_key", 0xF6, 0xFF, 0x94)
        malformed = [(tlv(11, b""), 0x6A80), (tlv(tag, seed[:-1]), 0x6700)]
        if tag == 10:
            malformed.append((body + body, 0x6A80))
        for value, status in malformed:
            c.cmd("invalid_pq_seed_import", 0xFE, algorithm, 0x9A, value, status=status)
            assert c.cmd("invalid_seed_keeps_key", 0xF7, 0, 0x9A) == before
        if c.host_only("PQ seed write failure"):
            c.wire.command("FAIL_WRITE 17")
            c.cmd("failed_pq_seed_import", 0xFE, algorithm, 0x9A,
                  tlv(tag, bytes(size)), status=0x6900)
            assert c.cmd("failed_seed_keeps_key", 0xF7, 0, 0x9A) == before
        c.cmd("move_imported_pq", 0xF6, 0x95, 0x9A)
        c.cmd("moved_pq_source_missing", 0xF7, 0, 0x9A, status=0x6A88)
        c.wire.command("RESET")
        c.select()
        assert c.cmd("persistent_moved_pq", 0xF7, 0, 0x95) == before
        c.verify()
        if tag == 9:
            message = b"pq-custom"
            answer = c.cmd("custom_moved_pq_sign", 0x87, algorithm, 0x95,
                           tlv(0x7C, tlv(0x82, b"") + tlv(0x81, message)))
            private.public_key().verify(fields(fields(answer)[0x7C])[0x82], message)
        else:
            secret, ciphertext = private.public_key().encapsulate()
            answer = c.cmd("custom_moved_pq_decaps", 0x87, algorithm, 0x95,
                           tlv(0x7C, tlv(0x82, b"") + tlv(0x86, ciphertext)))
            assert fields(fields(answer)[0x7C])[0x82] == secret
        c.auth()
        c.cmd("delete_imported_pq", 0xF6, 0xFF, 0x95)
        c.cmd("deleted_pq_missing", 0xF7, 0, 0x95, status=0x6A88)
    c.cmd("restore_custom_pq_mapping", 0xEE, 2, 0, config)


def pq_replacement(c):
    # A direct core host has no CCID framing validator. Exercise its command
    # failure path on both transports; outer rejection requires actual CCID.
    interruptions = ["select", "reset", "core_error"]
    if c.hardware:
        interruptions.append("ccid_rejected")
    else:
        c.report.setdefault("transport_only_omissions", []).append("CCID rejection during PQ generation")

    def interrupt_generation(body, algorithm, interruption):
        c.raw(f"pending_pq_{algorithm:02x}_{interruption}", 0x47, 0, 0x95, body, le=256, status=0x61FF)
        if interruption == "ccid_rejected":
            # Extended case 2 Le=1 is rejected before core entry. The following
            # GET RESPONSE must continue the pending public-key stream.
            with c.step("ccid_rejection_keeps_pq_response", 0xFD, 0x00, 0x00):
                answer, sw1, sw2 = c.wire.transmit(CCID_EXTENDED_GET_VERSION)
                assert not answer and (sw1, sw2) == (0x67, 0x00)
        # Leave at least one response fragment unread for every algorithm;
        # only draining the final fragment may publish the staged key.
        for _ in range({0xE2: 3, 0xE3: 5, 0xE4: 7, 0xE5: 1, 0xE6: 2, 0xE7: 4}[algorithm]):
            c.raw(f"partial_pq_public_{interruption}", 0xC0, le=256, status=0x61FF)
        if interruption == "reset":
            c.wire.command("RESET")
        elif interruption == "core_error":
            # Valid short GET VERSION, invalid P1: reaches PIV and closes the
            # previous response even though dispatch returns WRONG_P1P2.
            c.raw("core_error_abandons_pq_response", 0xFD, 1, le=256, status=0x6A86)
            c.raw("closed_pq_response", 0xC0, le=256, status=0x6986)
        c.select()

    for algorithm in range(0xE2, 0xE8):
        body = tlv(0xAC, tlv(0x80, bytes([algorithm])))
        for interruption in interruptions:
            interrupt_generation(body, algorithm, interruption)
            c.cmd("aborted_new_pq_key_absent", 0xF7, 0, 0x95, status=0x6A88)
            c.auth()
        c.generate(0, 0x95)
        c.cmd("name_before_pq_replacement", 0xF5, 1, 0x95, b"M\0")
        before = c.cmd("key_before_pq_replacement", 0xF7, 0, 0x95)
        for interruption in interruptions:
            interrupt_generation(body, algorithm, interruption)
            assert c.cmd("aborted_pq_keeps_key", 0xF7, 0, 0x95) == before
            assert c.cmd("aborted_pq_keeps_name", 0xF5, 0, 0x95) == b"M\0"
            c.auth()
        if c.host_only("PQ replacement write failure"):
            c.raw("pq_before_commit_failure", 0x47, 0, 0x95, body, le=256, status=0x61FF)
            c.wire.command("FAIL_WRITE 40")
            c.cmd("pq_commit_failure", 0xC0, le=256, status=0x6900)
            assert c.cmd("failed_pq_keeps_key", 0xF7, 0, 0x95) == before
            assert c.cmd("failed_pq_keeps_name", 0xF5, 0, 0x95) == b"M\0"
        generated = c.cmd("complete_pq_replacement", 0x47, 0, 0x95, body)
        metadata = fields(c.cmd("committed_pq_metadata", 0xF7, 0, 0x95))
        assert metadata[1] == bytes([algorithm]) and metadata[4] == fields(generated)[0x7F49]
        assert c.cmd("committed_pq_clears_name", 0xF5, 0, 0x95) == b""
        c.cmd("delete_pq_replacement_test_key", 0xF6, 0xFF, 0x95)


def randomized_eddsa_keys(c):
    randomized_eddsa(c, 3, 64)
    randomized_eddsa(c, 14, 114)


def randomized_eddsa(c, algorithm, signature_bytes):
    key = c.generate(algorithm)
    c.verify()
    message = bytes(range(256)) * 20
    signatures = []
    for _ in range(2):
        result = c.cmd(
            "randomized_eddsa", 0x87, 0xFF, 0x9A, tlv(0x7C, tlv(0x82, b"") + tlv(0x81, message))
        )
        sig = fields(fields(result)[0x7C])[0x82]
        assert len(sig) == signature_bytes
        key.verify(sig, message)
        signatures.append(sig)
    assert signatures[0] != signatures[1]
    result = c.cmd("stream_empty", 0x87, 0xFF, 0x9A, bytes.fromhex("7c0482008100"))
    key.verify(fields(fields(result)[0x7C])[0x82], b"")
    classic = b"deterministic short message"
    assert c.ga(algorithm, 0x9A, classic) == c.ga(algorithm, 0x9A, classic)
    config = c.cmd("read_before_disabling_stream_extension", 0xEE, 1, 0)
    c.cmd("disable_stream_extension", 0xEE, 2, 0, bytes([0]) + config[1:], le=None)
    c.cmd("disabled_stream_rejected", 0x87, 0xFF, 0x9A,
          bytes.fromhex("7c0482008100"), status=0x6A86)
    c.cmd("restore_stream_extension", 0xEE, 2, 0, config, le=None)


def sm2_operations(c):
    c.cmd("sm2_import", 0xFE, 0x54, 0x9A, tlv(6, sm2.V_DA), le=None)
    c.verify()
    public = fields(fields(c.cmd("sm2_metadata", 0xF7, 0, 0x9A))[4])[0x86][1:]
    assert public == sm2.V_PA
    metadata = fields(c.cmd("sm2_algorithm_metadata", 0xF7, 0, 0x9A))
    assert metadata[1] == b"\x54" and metadata[3] == b"\x02"

    def verify_sm2(sig, digest):
        assert len(sig) == 64
        r = int.from_bytes(sig[:32], "big")
        s = int.from_bytes(sig[32:], "big")
        assert 0 < r < sm2.N and 0 < s < sm2.N
        point = sm2.point_add(
            sm2.point_mul(s, sm2.G),
            sm2.point_mul((r + s) % sm2.N, (sm2.b2i(public[:32]), sm2.b2i(public[32:]))),
        )
        return point is not None and (int.from_bytes(digest, "big") + point[0]) % sm2.N == r

    digest = bytes(range(32))
    reply = c.cmd(
        "sm2_digest_sign", 0x87, 0x54, 0x9A, tlv(0x7C, tlv(0x82, b"") + tlv(0x81, digest))
    )
    assert verify_sm2(fields(fields(reply)[0x7C])[0x82], digest)
    c.cmd("sm2_short_digest", 0x87, 0x54, 0x9A,
          tlv(0x7C, tlv(0x82, b"") + tlv(0x81, digest[:-1])), status=0x6700)
    for own in [None, b"custom SM2 identity", bytes([0xA5]) * 32]:
        message = bytes(range(256)) * 20
        reply = c.cmd(
            "sm2_stream_sign",
            0x87,
            0x54,
            0x9A,
            tlv(0x7C, (tlv(0x80, own) if own else b"") + tlv(0x82, b"") + tlv(0x81, message)),
        )
        assert verify_sm2(
            fields(fields(reply)[0x7C])[0x82],
            sm2.sm3(sm2.sm2_z(own or sm2.ID_DEFAULT, public) + message),
        )
        if own:
            assert not verify_sm2(
                fields(fields(reply)[0x7C])[0x82],
                sm2.sm3(sm2.sm2_z(sm2.ID_DEFAULT, public) + message),
            )

    def stream(body, status=0x9000):
        request = tlv(0x7C, body)
        assert not c.raw("sm2_stream_header", 0x87, 0x54, 0x9A,
                         request[:2], cla=0x10)
        return c.raw("sm2_stream_finish", 0x87, 0x54, 0x9A,
                     request[2:], status=status)

    empty = tlv(0x82, b"") + tlv(0x81, b"")
    for body in [
        tlv(0x82, b"") + tlv(0x80, b"id") + tlv(0x81, b""),
        tlv(0x80, bytes(33)) + empty,
        tlv(0x80, b"") + empty,
        tlv(0x80, b"a") + tlv(0x80, b"b") + empty,
    ]:
        assert not stream(body, 0x6A80)
    # Chaining selects full-message hashing even for short and empty messages.
    # Successful signatures also prove recovery after rejected stream templates.
    for message in [b"", bytes(range(20))]:
        reply = stream(tlv(0x82, b"") + tlv(0x81, message))
        assert verify_sm2(fields(fields(reply)[0x7C])[0x82],
                          sm2.sm3(sm2.sm2_z(sm2.ID_DEFAULT, public) + message))
    config = c.cmd("sm2_extension_config", 0xEE, 1, 0)
    c.cmd("sm2_disable_extension", 0xEE, 2, 0, bytes([0]) + config[1:], le=None)
    assert not c.raw("sm2_disabled_stream", 0x87, 0x54, 0x9A,
                     tlv(0x7C, empty)[:2], cla=0x10, status=0x6A86)
    c.cmd("sm2_restore_extension", 0xEE, 2, 0, config, le=None)
    c.import_key(0, ec.derive_private_key(1, ec.SECP256R1()))
    assert not c.raw("sm2_wrong_key_type", 0x87, 0x54, 0x9A,
                     tlv(0x7C, empty)[:2], cla=0x10, status=0x6A86)
    c.cmd("sm2_restore_key", 0xFE, 0x54, 0x9A, tlv(6, sm2.V_DA), le=None)
    c.verify()
    exp = tlv(0x86, b"\x04" + sm2.V_PB) + tlv(0x87, b"\x04" + sm2.V_EB)
    # Cover both roles with an independent peer, custom identity binding and
    # the outer/inner BER length transitions at 125..128 derived bytes.
    for initiator, size in [(True, n) for n in (16, 32, 125, 126, 127, 128)] + [(False, 32), (False, 128)]:
        own, peer = (b"card-a", b"host-b-resp") if size == 32 else (sm2.ID_DEFAULT, sm2.ID_DEFAULT)
        custom = size == 32
        start = tlv(0x7C, (tlv(0x80, own) if custom else b"") + tlv(0x82, b""))
        inner = exp + (tlv(0x88, peer) if custom else b"")
        if size != 16:
            inner += tlv(0x89, size.to_bytes(2, "big"))
        if initiator:
            reply = c.cmd("sm2_initiator_start", 0x87, 0x54, 0x9A, start)
            encoded = fields(fields(reply)[0x7C])[0x82]
            assert len(encoded) == 65 and encoded[0] == 4
            eph = encoded[1:]
            reply = c.cmd("sm2_initiator_finish", 0x87, 0x54, 0x9A,
                          tlv(0x7C, tlv(0x82, b"") + tlv(0x85, inner)))
            actual = fields(fields(reply)[0x7C])[0x82]
            assert reply == tlv(0x7C, tlv(0x82, actual))
        else:
            reply = c.cmd("sm2_responder", 0x87, 0x54, 0x9A,
                          tlv(0x7C, (tlv(0x80, own) if custom else b"") + tlv(0x82, b"") + tlv(0x85, inner)))
            values = fields(fields(reply)[0x7C])
            assert len(values[0x82]) == 65 and values[0x82][0] == 4
            eph, actual = values[0x82][1:], values[0x85]
            assert reply == tlv(0x7C, tlv(0x82, values[0x82]) + tlv(0x85, actual))
        expected = sm2.key_exchange_full(
            int(initiator), peer, own, sm2.V_DB, sm2.V_PB,
            sm2.V_RB, sm2.V_EB, public, eph, size,
        )[0]
        assert len(actual) == size and actual == expected
        if custom:
            wrong = sm2.key_exchange_full(
                int(initiator), sm2.ID_DEFAULT, sm2.ID_DEFAULT, sm2.V_DB, sm2.V_PB,
                sm2.V_RB, sm2.V_EB, public, eph, size,
            )[0]
            assert actual != wrong
    c.cmd(
        "sm2_reject_plain_ecdh",
        0x87,
        0x54,
        0x9A,
        tlv(0x7C, tlv(0x82, b"") + tlv(0x85, b"\x04" + sm2.V_PB)),
        status=0x6A80,
    )

    start = tlv(0x7C, tlv(0x82, b""))
    finish = tlv(0x7C, tlv(0x82, b"") + tlv(0x85, exp))
    invalid = [
        exp + tlv(0x89, n.to_bytes(2, "big")) for n in (0, 129)
    ] + [
        tlv(0x86, b"\x04" + sm2.V_PB) * 2,
        exp + tlv(0x8A, b""),
        exp + b"\0",
    ]
    for index in (0, 1):
        points = [bytearray(sm2.V_PB), bytearray(sm2.V_EB)]
        points[index][-1] ^= 1
        invalid.append(tlv(0x86, b"\x04" + points[0]) + tlv(0x87, b"\x04" + points[1]))
    for inner in invalid:
        assert not c.cmd("sm2_invalid_peer_template", 0x87, 0x54, 0x9A,
                         tlv(0x7C, tlv(0x82, b"") + tlv(0x85, inner)),
                         status=0x6700 if inner == exp + b"\0" else 0x6A80)
    for own in (b"", bytes(33)):
        assert not c.cmd("sm2_invalid_agreement_identity", 0x87, 0x54, 0x9A,
                         tlv(0x7C, tlv(0x80, own) + tlv(0x82, b"")), status=0x6A80)
    assert not c.cmd("sm2_missing_response_tag", 0x87, 0x54, 0x9A,
                     tlv(0x7C, tlv(0x80, b"id")), status=0x6A80)

    c.import_key(0, ec.derive_private_key(1, ec.SECP256R1()), 0x95)
    assert not c.cmd("sm2_agreement_wrong_key_type", 0x87, 0x54, 0x95, start, status=0x6A86)
    c.cmd("sm2_delete_mismatch_key", 0xF6, 0xFF, 0x95)
    assert not c.cmd("sm2_agreement_empty_slot", 0x87, 0x54, 0x95, start, status=0x6985)

    # After each interruption, a peer template must be a fresh responder
    # operation. Verify its key independently, rather than just checking SW.
    for interruption in ("restart", "identity", "sign", "verify", "select", "reset"):
        c.cmd("sm2_before_interruption", 0x87, 0x54, 0x9A, start)
        if interruption == "restart":
            assert not c.cmd("sm2_duplicate_start", 0x87, 0x54, 0x9A, start, status=0x6985)
        elif interruption == "identity":
            assert not c.cmd("sm2_change_identity_mid_session", 0x87, 0x54, 0x9A,
                             tlv(0x7C, tlv(0x80, b"x") + tlv(0x82, b"") + tlv(0x85, exp)),
                             status=0x6A80)
        elif interruption == "sign":
            reply = c.cmd("sm2_sign_interrupts_agreement", 0x87, 0x54, 0x9A,
                          tlv(0x7C, tlv(0x82, b"") + tlv(0x81, digest)))
            assert verify_sm2(fields(fields(reply)[0x7C])[0x82], digest)
        elif interruption == "verify":
            c.verify()
        else:
            if interruption == "reset":
                c.wire.command("RESET")
            c.select()
            c.verify()
        reply = fields(fields(c.cmd("sm2_recover_as_responder", 0x87, 0x54, 0x9A, finish))[0x7C])
        assert 0x85 in reply, interruption
        expected = sm2.key_exchange_full(
            0, sm2.ID_DEFAULT, sm2.ID_DEFAULT, sm2.V_DB, sm2.V_PB,
            sm2.V_RB, sm2.V_EB, public, reply[0x82][1:], 16,
        )[0]
        assert reply[0x85] == expected
    c.auth()

    # One shared initiator state must survive a responder operation on another
    # slot. Exercise both PIN_NEVER and one verification for PIN_ONCE.
    for policy in (1, 2):
        for slot, private in ((0x9A, sm2.V_DA), (0x9C, sm2.V_DB)):
            c.cmd("sm2_interleaved_import", 0xFE, 0x54, slot,
                  tlv(6, private) + tlv(0xAA, bytes([policy])), le=None)
        c.select()
        if policy == 2:
            c.verify()
        a = fields(fields(c.cmd("sm2_slot_a_start", 0x87, 0x54, 0x9A, start))[0x7C])[0x82]
        assert len(a) == 65 and a[0] == 4
        peer = tlv(0x86, b"\x04" + sm2.V_PA) + tlv(0x87, a)
        b = fields(fields(c.cmd("sm2_slot_b_respond", 0x87, 0x54, 0x9C,
                               tlv(0x7C, tlv(0x82, b"") + tlv(0x85, peer))))[0x7C])
        assert len(b[0x82]) == 65 and b[0x82][0] == 4 and len(b[0x85]) == 16
        peer = tlv(0x86, b"\x04" + sm2.V_PB) + tlv(0x87, b[0x82])
        derived = fields(fields(c.cmd("sm2_slot_a_finish", 0x87, 0x54, 0x9A,
                                     tlv(0x7C, tlv(0x82, b"") + tlv(0x85, peer))))[0x7C])
        assert derived == {0x82: b[0x85]}
        c.cmd("sm2_completed_exchange_can_restart", 0x87, 0x54, 0x9A, start)
        c.select()
        c.auth()
    c.cmd("sm2_always_import", 0xFE, 0x54, 0x9A,
          tlv(6, sm2.V_DA) + tlv(0xAA, b"\x03"), le=None)
    c.select()
    for request in (start, finish):
        assert not c.cmd("sm2_always_requires_pin", 0x87, 0x54, 0x9A,
                         request, status=0x6982)
    c.verify()
    reply = fields(fields(c.cmd("sm2_always_authorized_responder", 0x87, 0x54, 0x9A, finish))[0x7C])
    expected = sm2.key_exchange_full(
        0, sm2.ID_DEFAULT, sm2.ID_DEFAULT, sm2.V_DB, sm2.V_PB,
        sm2.V_RB, sm2.V_EB, public, reply[0x82][1:], 16,
    )[0]
    assert reply[0x85] == expected
    assert not c.cmd("sm2_always_consumed_pin", 0x87, 0x54, 0x9A, finish, status=0x6982)
    c.auth()
    c.cmd("sm2_restore_once_policy", 0xFE, 0x54, 0x9A,
          tlv(6, sm2.V_DA) + tlv(0xAA, b"\x02"), le=None)


def attestation(c):
    c.wire.command("RESET")
    c.select()
    c.cmd("unauthorized_f9_generate", 0x47, 0, 0xF9,
          tlv(0xAC, tlv(0x80, b"\x14")), status=0x6982)
    c.cmd("unauthorized_f9_certificate_write", 0xDB, 0x3F, 0xFF,
          tlv(0x5C, bytes.fromhex("5fff01")) + tlv(0x53, b""), status=0x6982)
    c.auth()
    c.cmd("f9_reject_p256_generate", 0x47, 0, 0xF9,
          tlv(0xAC, tlv(0x80, b"\x11")), status=0x6A80)
    c.cmd("f9_reject_p256_import", 0xFE, 0x11, 0xF9,
          tlv(6, bytes(31) + b"\x01"), status=0x6A86)
    c.generate(0, policies=tlv(0xAA, b"\x03") + tlv(0xAB, b"\x03"))
    if c.host_only("attestation with missing issuer key"):
        c.wire.command("REMOVE 41")
        assert not c.cmd("attestation_without_issuer", 0xF9, 0x9A, status=0x6A88)
    c.put(0x5FFF01, tlv(0x53, b""))
    c.generate(2, 0xF9)
    assert not c.cmd("attestation_without_certificate", 0xF9, 0x9A, status=0x6A88)
    metadata = fields(c.cmd("f9_generated_metadata", 0xF7, 0, 0xF9))
    assert metadata[1] == b"\x14" and metadata[3] == b"\x01"
    c.cmd("no_move_into_f9", 0xF6, 0xF9, 0x9A, status=0x6A86)
    c.cmd("no_delete_f9", 0xF6, 0xFF, 0xF9, status=0x6A86)
    c.put(0x5FFF01, tlv(0x53, b""))
    issuer_key = ec.generate_private_key(ec.SECP384R1())
    c.import_key(2, issuer_key, 0xF9)
    assert fields(c.cmd("f9_imported_metadata", 0xF7, 0, 0xF9))[3] == b"\x02"
    c.cmd("issuer_container_name", 0xF5, 1, 0xF9, b"F\0")
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Independent attestation CA")])
    now = datetime.datetime.now(datetime.timezone.utc)
    issuer = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(issuer_key.public_key())
        .serial_number(17)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=365))
        .sign(issuer_key, hashes.SHA384())
    )
    c.put(
        0x5FFF01,
        tlv(
            0x53,
            tlv(0x70, issuer.public_bytes(serialization.Encoding.DER))
            + tlv(0x71, b"\0")
            + tlv(0xFE, b""),
        ),
    )
    if c.host_only("attestation certificate with missing key"):
        c.wire.command("REMOVE 41")
        assert not c.cmd("attestation_certificate_without_key", 0xF9, 0x9A, status=0x6A88)
    c.import_key(2, issuer_key, 0xF9)
    c.cmd("restore_issuer_name", 0xF5, 1, 0xF9, b"F\0")
    serial = c.cmd("attestation_device_serial", 0xF8)
    assert len(serial) == 4
    pq_subjects = {
        11: (0xE3, mldsa.MLDSA65PublicKey),
        12: (0xE6, mlkem.MLKEM768PublicKey),
        13: (0xE2, mldsa.MLDSA44PublicKey),
        0xE5: (0xE5, MLKEM512PublicKey),
        16: (0xE4, mldsa.MLDSA87PublicKey),
        17: (0xE7, mlkem.MLKEM1024PublicKey),
    }
    for alg in [*range(9), 10, 14, 15, *pq_subjects]:
        if alg in pq_subjects:
            wire_id, public_cls = pq_subjects[alg]
            encoded = fields(
                c.cmd("attest_pq_generate", 0x47, 0, 0x9A, tlv(0xAC, tlv(0x80, bytes([wire_id]))))
            )[0x7F49]
            tag = 0x87 if wire_id <= 0xE4 else 0x88
            public = public_cls.from_public_bytes(fields(encoded)[tag])
        elif alg == 10:
            encoded = fields(c.cmd("attest_sm2_generate", 0x47, 0, 0x9A,
                                   tlv(0xAC, tlv(0x80, b"\x54"))))[0x7F49]
            point = fields(encoded)[0x86]
            assert len(point) == 65 and point[0] == 4
            sm2_spki = tlv(0x30, tlv(0x30, bytes.fromhex("06072a8648ce3d020106082a811ccf5501822d"))
                           + tlv(0x03, b"\0" + point))
        else:
            policies = tlv(0xAA, b"\x03") + tlv(0xAB, b"\x03") if alg == 0 else b""
            public = c.generate(alg, policies=policies)
        certificate = x509.load_der_x509_certificate(c.cmd(f"attest_alg_{alg}", 0xF9, 0x9A))
        issuer_key.public_key().verify(
            certificate.signature, certificate.tbs_certificate_bytes, ec.ECDSA(hashes.SHA384())
        )
        assert certificate.issuer == issuer.subject
        assert certificate.not_valid_before_utc == issuer.not_valid_before_utc
        assert certificate.not_valid_after_utc == issuer.not_valid_after_utc
        assert certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "CanoKey PIV Attestation 9a"
        extensions = {e.oid.dotted_string: e.value.value for e in certificate.extensions}
        assert extensions == {
            "1.3.6.1.4.1.66602.1.1": serial,
            "1.3.6.1.4.1.66602.1.2": b"\x03\x03",
        }
        if alg == 10:
            # OpenSSL does not expose SM2 through cryptography's public_key API.
            # Require the complete expected SPKI (algorithm OIDs and exact point).
            assert sm2_spki in certificate.tbs_certificate_bytes
        elif alg == 0xE5:
            # cryptography cannot expose ML-KEM-512 keys. Check the complete
            # SPKI, including absent parameters and the independently derived key.
            spki = tlv(0x30, tlv(0x30, bytes.fromhex("0609608648016503040401"))
                       + tlv(0x03, b"\0" + public.public_bytes_raw()))
            assert spki in certificate.tbs_certificate_bytes
        else:
            assert certificate.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            ) == public.public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            )
    c.cmd("restore_attested_slot_policy", 0xFE, 0x11, 0x9A,
          tlv(6, (1).to_bytes(32, "big"))
          + tlv(0xAA, b"\x02") + tlv(0xAB, b"\x01"), le=None)
    c.cmd("no_attestation_for_import", 0xF9, 0x9A, status=0x6A88)

    # ATTEST needs no PIN. Even a verified PIN must not enable private operations on F9.
    c.verify()
    digest = hashlib.sha384(b"forged attestation").digest()
    template = tlv(0x7C, tlv(0x82, b"") + tlv(0x81, digest))
    assert not c.raw("f9_sign", 0x87, 0x14, 0xF9, template, le=256, status=0x6A86)
    assert not c.raw("f9_chained_sign_first", 0x87, 0x14, 0xF9, template[:20], cla=0x10)
    assert not c.raw("f9_chained_sign_last", 0x87, 0x14, 0xF9, template[20:], le=256, status=0x6A86)
    peer = issuer_key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    agreement = tlv(0x7C, tlv(0x82, b"") + tlv(0x85, peer))
    assert not c.raw("f9_ecdh", 0x87, 0x14, 0xF9, agreement, le=256, status=0x6A86)
    return issuer_key, issuer


def malformed_commands(c):
    # Fixed command-boundary regressions, with explicit outcomes and recovery.
    for ins, p1, p2, body in (
        (0x87, 0x0A, 0x9B, b""),
        (0x87, 0x0A, 0x9B, b"\x7c"),
        (0xCB, 0x3F, 0xFF, b""),
        (0xDB, 0x3F, 0xFF, bytes.fromhex("5c035fc1")),
        (0x47, 0, 0x9A, bytes.fromhex("ac008001")),
        (0xFE, 7, 0x9C, bytes.fromhex("013e0100")),
    ):
        c.cmd("truncated_command", ins, p1, p2, body, status=0x6700)
    c.cmd("wrong_management_template", 0x87, 0x0A, 0x9B, bytes(2), status=0x6A80)
    c.cmd("unsupported_management_algorithm", 0x87, 0xFF, 0x9B,
          bytes.fromhex("7c00"), status=0x6A86)
    c.auth()


def eddsa_interruptions(c, algorithm):
    raw = c.raw
    public = c.generate(algorithm)
    c.verify()
    message = b"x" * 544
    public.verify(c.ga(algorithm, 0x9A, message), message)
    raw(
        "oversized_deterministic_eddsa",
        0x87,
        wire_id(algorithm),
        0x9A,
        tlv(0x7C, tlv(0x82, b"") + tlv(0x81, b"x" * 545))[:80],
        cla=0x10,
        status=0x6700,
    )
    empty = bytes.fromhex("7c0482008100")
    for body, status in ((bytes.fromhex("7c058201008100"), 0x6A80),
                         (bytes.fromhex("7c0582008100"), 0x6700),
                         (empty[:3], 0x6700)):
        raw("malformed_stream_template", 0x87, 0xFF, 0x9A, body, status=status)
    assert raw("complete_stream_waits_for_final_fragment", 0x87, 0xFF, 0x9A,
               empty, cla=0x10) == b""
    answer = raw("empty_final_fragment_finishes_stream", 0x87, 0xFF, 0x9A, le=256)
    public.verify(fields(fields(answer)[0x7C])[0x82], b"")
    if c.hardware:
        raw("stream_before_ccid_rejection", 0x87, 0xFF, 0x9A, empty[:2], cla=0x10)
        with c.step("ccid_rejection_keeps_stream_prefix", 0xFD, 0x00, 0x00):
            answer, sw1, sw2 = c.wire.transmit(CCID_EXTENDED_GET_VERSION)
            assert not answer and (sw1, sw2) == (0x67, 0x00)
        answer = c.cmd("stream_finishes_after_ccid_rejection", 0x87, 0xFF, 0x9A, empty[2:])
        public.verify(fields(fields(answer)[0x7C])[0x82], b"")
    else:
        c.report.setdefault("transport_only_omissions", []).append(
            f"CCID rejection during 0x{wire_id(algorithm):02x} streamed signing"
        )
    # Valid short GET VERSION with P1=1 reaches core; unsupported CLA is also
    # a core dispatch error. Both cancel the previous streamed command.
    for rejected, status in (("00fd010000", 0x6A86), ("80fd000000", 0x6E00)):
        raw("stream_before_rejected_command", 0x87, 0xFF, 0x9A, empty[:2], cla=0x10)
        answer, a, b = c.wire.transmit(bytes.fromhex(rejected))
        assert not answer and (a << 8 | b) == status
        raw("stale_stream_suffix_rejected", 0x87, 0xFF, 0x9A, empty[2:], status=0x6A80)
        answer = c.cmd("stream_recovers_after_rejection", 0x87, 0xFF, 0x9A, empty)
        public.verify(fields(fields(answer)[0x7C])[0x82], b"")
    raw("stream_before_algorithm_change", 0x87, 0xFF, 0x9A, empty[:2], cla=0x10)
    raw("changed_stream_algorithm_rejected", 0x87, wire_id(algorithm), 0x9A, empty[2:], status=0x6A80)
    public.verify(c.ga(algorithm, 0x9A, b"recovered"), b"recovered")


def interruptions(c):
    raw = c.raw
    old = c.get(0x5FC109)
    raw(
        "put_interrupted",
        0xDB,
        0x3F,
        0xFF,
        tlv(0x5C, b"\x5f\xc1\x09") + b"new partial value",
        cla=0x10,
    )
    c.select()
    c.verify()
    assert c.get(0x5FC109) == old
    before = c.public(0).public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    raw("import_interrupted", 0xFE, 0x11, 0x9A, b"\x06\x20" + b"\1" * 8, cla=0x10)
    c.select()
    assert (
        c.public(0).public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        == before
    )
    c.cmd("malformed_get", 0xCB, 0x3F, 0xFF, b"\x5c\x03\x5f", status=0x6700)
    c.cmd("read_only_discovery", 0xDB, 0x3F, 0xFF, tlv(0x5C, b"\x7e") + b"bad", status=0x6A82)
    raw("name_chaining_forbidden", 0xF5, 1, 0x9A, b"ab", cla=0x10, status=0x6E00)
    c.cmd("invalid_utf16", 0xF5, 1, 0x9A, b"\x00\xd8", status=0x6A80)
    eddsa_interruptions(c, 14)
    eddsa_interruptions(c, 3)
    raw("pq_partial_public", 0x47, 0, 0x9A, tlv(0xAC, tlv(0x80, b"\xe3")), le=1, status=0x61FF)
    c.select()
    raw("abandoned_public_not_readable", 0xC0, le=256, status=0x6986)
    assert fields(c.cmd("abandoned_generation_keeps_ed25519", 0xF7, 0, 0x9A))[1] == b"\xe0"
    c.cmd("complete_pq_for_signing", 0x47, 0, 0x9A, tlv(0xAC, tlv(0x80, b"\xe3")))
    c.verify()
    body = tlv(0x7C, tlv(0x82, b"") + tlv(0x81, b"x" * 1000))
    raw("pq_partial_sign", 0x87, 0xE3, 0x9A, body[:80], cla=0x10)
    c.select()
    c.wire.command("RESET")
    c.select()
    c.auth()
    c.verify()
    reply = c.cmd(
        "pq_after_abort", 0x87, 0xE3, 0x9A, tlv(0x7C, tlv(0x82, b"") + tlv(0x81, b"abort recovery"))
    )
    public = mldsa.MLDSA65PublicKey.from_public_bytes(
        fields(fields(c.cmd("pq_after_abort_public", 0xF7, 0, 0x9A))[4])[0x87]
    )
    public.verify(fields(fields(reply)[0x7C])[0x82], b"abort recovery")


def slot_policy_defaults(c):
    c.auth()
    scalar = (3).to_bytes(32, "big")
    seed = tlv(0xAA, b"\x03") + tlv(0xAB, b"\x03")
    defaults_tlv = tlv(0xAA, b"\x00") + tlv(0xAB, b"\x00")
    touched_slots = (0x9A, 0x9C, 0x9D, 0x9E, 0x82, 0x95)

    def policies(slot):
        return fields(c.cmd("slot_policy_metadata", 0xF7, 0, slot))[2]

    def generate_raw(slot, extra, alg=0x11):
        c.cmd("policy_generate", 0x47, 0, slot, tlv(0xAC, tlv(0x80, bytes([alg])) + extra), le=None)

    def import_raw(slot, extra):
        c.cmd("policy_import", 0xFE, 0x11, slot, tlv(6, scalar) + extra, le=None)

    try:
        for slot, default_pin in ((0x9A, 2), (0x9C, 3), (0x9D, 2), (0x9E, 1), (0x82, 2), (0x95, 2)):
            expected_default = bytes([default_pin, 1])
            generate_raw(slot, seed)
            assert policies(slot) == b"\x03\x03"
            generate_raw(slot, b"")
            assert policies(slot) == expected_default

            generate_raw(slot, seed)
            generate_raw(slot, defaults_tlv)
            assert policies(slot) == expected_default

            generate_raw(slot, seed)
            generate_raw(slot, tlv(0xAA, b"\x01"))
            assert policies(slot) == b"\x01\x01"

            generate_raw(slot, seed)
            generate_raw(slot, tlv(0xAB, b"\x03"))
            assert policies(slot) == bytes([default_pin, 3])

            import_raw(slot, b"")
            assert policies(slot) == expected_default

            import_raw(slot, seed)
            assert policies(slot) == b"\x03\x03"
            import_raw(slot, b"")
            assert policies(slot) == expected_default
            c.import_key(0, ec.derive_private_key(4, ec.SECP256R1()), slot)
            assert policies(slot) == expected_default

            import_raw(slot, seed)
            import_raw(slot, defaults_tlv)
            assert policies(slot) == expected_default

            import_raw(slot, seed)
            import_raw(slot, tlv(0xAA, b"\x01"))
            assert policies(slot) == b"\x01\x01"

            import_raw(slot, seed)
            import_raw(slot, tlv(0xAB, b"\x03"))
            assert policies(slot) == bytes([default_pin, 3])

            c.cmd("pq_policy_seed", 0x47, 0, slot, tlv(0xAC, tlv(0x80, b"\xe3") + seed), le=None)
            assert policies(slot) == b"\x03\x03"
            c.cmd("pq_policy_reset", 0x47, 0, slot, tlv(0xAC, tlv(0x80, b"\xe3")), le=None)
            assert policies(slot) == expected_default

            import_raw(slot, tlv(0xAA, b"\x01") + tlv(0xAB, b"\x03"))
            before = c.cmd("before_failed_policy_replacement", 0xF7, 0, slot)
            assert policies(slot) == b"\x01\x03"
            c.cmd("reject_truncated_generate_policy", 0x47, 0, slot,
                  tlv(0xAC, tlv(0x80, b"\x11") + b"\xaa"), status=0x6700, le=None)
            assert c.cmd("after_rejected_generate", 0xF7, 0, slot) == before
            c.cmd("reject_invalid_generate_policy", 0x47, 0, slot,
                  tlv(0xAC, tlv(0x80, b"\x11") + tlv(0xAA, b"\xff")), status=0x6A80, le=None)
            assert c.cmd("after_invalid_generate", 0xF7, 0, slot) == before
            c.cmd("reject_truncated_import_policy", 0xFE, 0x11, slot,
                  tlv(6, scalar) + b"\xaa", status=0x6700, le=None)
            assert c.cmd("after_rejected_import", 0xF7, 0, slot) == before
            c.cmd("reject_invalid_import_policy", 0xFE, 0x11, slot,
                  tlv(6, scalar) + tlv(0xAA, b"\xff"), status=0x6A80, le=None)
            assert c.cmd("after_invalid_import", 0xF7, 0, slot) == before
    finally:
        for slot in touched_slots:
            c.cmd("cleanup_policy_slot", 0xF6, 0xFF, slot, le=None)


def slots(c):
    private = ec.derive_private_key(1, ec.SECP256R1())
    digest = hashlib.sha256(b"default slot usage").digest()
    peer = ec.derive_private_key(2, ec.SECP256R1())
    point = peer.public_key().public_bytes(serialization.Encoding.X962,
                                          serialization.PublicFormat.UncompressedPoint)
    for slot, policy in ((0x9A, 2), (0x9C, 3), (0x9D, 2), (0x9E, 1), (0x82, 2), (0x95, 2)):
        c.cmd("clear_slot_before_default_import", 0xF6, 0xFF, slot)
        c.import_key(0, private, slot)
        assert fields(c.cmd("default_import_policy", 0xF7, 0, slot))[2] == bytes([policy, 1])
        c.verify()
        signature = c.ga(0, slot, digest)
        private.public_key().verify(signature, digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        c.verify()
        assert c.ga(0, slot, point, 0x85) == peer.exchange(ec.ECDH(), private.public_key())
        c.cmd("delete_default_policy_test_key", 0xF6, 0xFF, slot)
    for slot in range(0x82, 0x96):
        c.cmd("retired_slot_initially_missing", 0xF7, 0, slot, status=0x6A88)
        c.generate(0, slot)
        metadata = fields(c.cmd("retired_slot_metadata", 0xF7, 0, slot))
        assert metadata[1] == b"\x11" and metadata[2] == b"\x02\x01"
    directory = fields(c.cmd("directory", 0xF7, 1, 0))
    entries = directory[2]
    assert all(slot in entries[::6] for slot in range(0x82, 0x96))
    for slot in range(0x82, 0x96):
        c.cmd("delete_retired", 0xF6, 0xFF, slot, le=None)
        c.cmd("deleted_retired_slot_missing", 0xF7, 0, slot, status=0x6A88)
    c.generate(0)
    c.verify()
    name = "PIV测试".encode("utf-16le")
    c.cmd("name_set", 0xF5, 1, 0x9A, name, le=None)
    assert c.cmd("name_get", 0xF5, 0, 0x9A) == name
    c.cmd("move", 0xF6, 0x82, 0x9A, le=None)
    assert c.cmd("moved_name", 0xF5, 0, 0x82) == name
    c.cmd("absent_metadata", 0xF7, 0, 0x9A, status=0x6A88)
    c.cmd("delete", 0xF6, 0xFF, 0x82, le=None)
    c.generate(0, 0x9C)
    digest = hashlib.sha256(b"once").digest()
    c.verify()
    changed_pin = b"7654321\xff"
    c.cmd("change_pin", 0x24, 0, 0x80, PIN + changed_pin, le=None)
    c.cmd("change_preserves_pin_status", 0x20, 0, 0x80, le=None)
    c.ga(0, 0x9C, digest, status=0x6982)
    c.cmd("verify_changed_pin", 0x20, 0, 0x80, changed_pin, le=None)
    c.cmd("reset_pin", 0x2C, 0, 0x80, b"12345678" + PIN, le=None)
    c.cmd("reset_preserves_pin_status", 0x20, 0, 0x80, le=None)
    c.ga(0, 0x9C, digest, status=0x6982)
    c.cmd("reset_bad_puk", 0x2C, 0, 0x80, b"0000000087654321", le=None, status=0x63C2)
    c.get(0x5FC109, status=0x6982)
    c.verify()
    c.ga(0, 0x9C, digest)
    c.cmd("query_does_not_reauthorize_always_pin", 0x20, 0, 0x80, le=None)
    c.ga(0, 0x9C, digest, status=0x6982)


def reset_and_persistence(c, issuer_key, issuer):
    c.cmd("set_retries", 0xFA, 5, 4, le=None)
    assert fields(c.cmd("pin_metadata", 0xF7, 0, 0x80))[6] == b"\x05\x05"
    c.cmd("unauthorized_after_retries", 0x47, 0, 0x9A, tlv(0xAC, tlv(0x80, b"\x11")), status=0x6982)
    c.auth()
    new = bytes(range(24))
    c.cmd("rotate_management", 0xFF, 0xFF, 0xFF, bytes([0x0A, 0x9B, 24]) + new, le=None)
    c.auth(new)
    config = b"\x00\x22" + DEFAULT_ALGORITHMS[2:]  # Disable extensions and remap Ed25519.
    c.cmd("write_algorithms", 0xEE, 2, 0, config, le=None)
    c.wire.command("RESET")
    c.select()
    assert c.cmd("persistent_algorithms", 0xEE, 1, 0) == config
    c.cmd("reset_clears_pin", 0x20, 0, 0x80, le=None, status=0x63C5)
    c.auth(new)
    for remaining in reversed(range(5)):
        c.cmd("block_pin", 0x20, 0, 0x80, b"00000000", le=None, status=0x63C0 + remaining)
    for remaining in reversed(range(4)):
        c.cmd("block_puk", 0x24, 0, 0x81, b"0000000012345678", le=None, status=0x63C0 + remaining)
    c.cmd("piv_reset", 0xFB, le=None)
    assert c.cmd("reset_session_algorithms", 0xEE, 1) == DEFAULT_ALGORITHMS
    c.wire.command("RESET")
    c.select()
    c.auth()
    c.verify()
    c.cmd("reset_deleted_key", 0xF7, 0, 0x9C, status=0x6A88)
    assert c.get(0x5FFF01) == tlv(
        0x53,
        tlv(0x70, issuer.public_bytes(serialization.Encoding.DER))
        + tlv(0x71, b"\0")
        + tlv(0xFE, b""),
    )
    assert c.public(2, 0xF9).public_numbers() == issuer_key.public_key().public_numbers()
    assert c.cmd("reset_preserves_issuer_name", 0xF5, 0, 0xF9) == b"F\0"
    # Ed25519 must work under its default ID after reboot, signed by the retained issuer.
    public = c.generate(3)
    proof = x509.load_der_x509_certificate(c.cmd("attestation_after_piv_reset", 0xF9, 0x9A))
    issuer_key.public_key().verify(proof.signature, proof.tbs_certificate_bytes, ec.ECDSA(hashes.SHA384()))
    assert proof.public_key() == public


def run(wire, progress=None, report=None, *, hardware=False):
    c = Piv(wire, progress, report)
    c.hardware = hardware
    try:
        for scenario in (
            unauthenticated_queries,
            authentication,
            directory_and_move,
            invalid_startup_configuration,
            host_managed_objects,
            management_rotation,
            algorithm_configuration,
            retry_configuration,
            object_capacity,
            objects,
            container_names,
            classic_keys,
            custom_p521,
            encoding_regressions,
            import_boundary_regressions,
            invalid_private_inputs,
            pq_keys,
            pq_seed_lifecycle,
            pq_replacement,
            randomized_eddsa_keys,
            sm2_operations,
            slot_policy_defaults,
        ):
            c.report["scenario"] = scenario.__name__
            scenario(c)
        c.report["scenario"] = "attestation"
        issuer_key, issuer = attestation(c)
        for scenario in (malformed_commands, interruptions, slots):
            c.report["scenario"] = scenario.__name__
            scenario(c)
        c.report["scenario"] = "reset_and_persistence"
        reset_and_persistence(c, issuer_key, issuer)
    except Exception as error:
        c.report["error"] = repr(error)
        raise
    c.report["passed"] = True
    return c.report


if __name__ == "__main__":
    args = argparse.ArgumentParser()
    args.add_argument("--host", required=True)
    a = args.parse_args()
    with connection(a.host) as wire:
        print(json.dumps(run(wire)))
