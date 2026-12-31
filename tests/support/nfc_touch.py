#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise OpenPGP and PIV tap admission through the NFC transport."""
from contextlib import closing
import sys

from nfc_execution import Execution
from card_test import fields, tlv
from key_test import ALICE_PUBLIC, pubkey
from openpgp_normal import Card as OpenPgp, exercise
from piv_normal import KEY, Piv, aes

ED25519 = 3
X25519 = 4
MESSAGE = b"NFC tap confirmation"
UIF_FAILED = 0x6600
PIV_EXPIRED = 0x6400
WINDOW_MS = 15_000


def idle(wire, milliseconds):
    # Retire the final TX before advancing time on a clean RF link.
    wire.raw("POLL 0")
    wire.raw(f"TICK {milliseconds}")


def openpgp(wire):
    c = OpenPgp(wire)
    c.select()
    c.verify()
    c.attrs(ED25519, 0)
    key = pubkey(ED25519, c.public(0, True))
    c.attrs(X25519, 1)
    decipher_key = pubkey(X25519, c.public(1, True))
    c.attrs(ED25519, 2)
    auth_key = pubkey(ED25519, c.public(2, True))
    c.put(0x0102, bytes([60]))
    c.put(0xD6, bytes([0x02, 0x20]))

    # Each presence check advances the fixture clock by one millisecond.
    # A successful signature at 14999 ms must not cache beyond 15000 ms.
    idle(wire, WINDOW_MS - 2)
    exercise(c, ED25519, 0, key)
    c.verify(0x81)
    assert not c.cmd("expired", 0x2A, 0x9E, 0x9A, MESSAGE, status=UIF_FAILED)
    c.cmd("grant_consumed", 0x2A, 0x9E, 0x9A, MESSAGE, status=0x6982)
    assert fields(fields(c.get(0x7A))[0x7A])[0x93] == (1).to_bytes(3, "big")
    # Only the signing key requires UIF. Authentication still works after expiry.
    exercise(c, ED25519, 2, auth_key)

    for tag in (0xD7, 0xD8):
        c.put(tag, bytes([0x01, 0x20]))
    c.verify(0x82)
    peer = tlv(0xA6, tlv(0x7F49, tlv(0x86, ALICE_PUBLIC)))
    assert not c.cmd("expired_decipher", 0x2A, 0x80, 0x86, peer, status=UIF_FAILED)
    assert not c.cmd("expired_auth", 0x88, data=MESSAGE, status=UIF_FAILED)

    wire.raw("HALT 0")
    wire.number = 0
    c.select()
    c.verify(0x81)
    c.cmd("reactivation", 0x2A, 0x9E, 0x9A, MESSAGE, status=UIF_FAILED)
    wire.retap()
    c.select()
    exercise(c, ED25519, 0, key)
    exercise(c, X25519, 1, decipher_key)
    exercise(c, ED25519, 2, auth_key)


def piv(wire):
    c = Piv(wire)
    c.select()
    c.auth()
    cached = c.generate(ED25519, 0x9A, tlv(0xAB, b"\x03"))
    always = c.generate(ED25519, 0x9C, tlv(0xAB, b"\x02"))
    never = c.generate(ED25519, 0x9D, tlv(0xAB, b"\x01"))
    c.cmd("management_touch", 0xFF, 0xFF, 0xFE, bytes.fromhex("0a9b18") + KEY, le=None)
    wire.retap()
    c.select()
    c.auth()
    idle(wire, WINDOW_MS - 1000)
    c.verify()
    always.verify(c.ga(ED25519, 0x9C, MESSAGE), MESSAGE)
    c.verify()
    cached.verify(c.ga(ED25519, 0x9A, MESSAGE), MESSAGE)
    # Start management authentication before expiry and submit a valid proof
    # afterwards. Neither the challenge nor the cached signature extends the tap.
    reply = c.cmd("challenge", 0x87, 0x0A, 0x9B, tlv(0x7C, tlv(0x81, b"")))
    proof = aes(KEY, fields(fields(reply)[0x7C])[0x81])
    idle(wire, 1000)
    c.cmd("proof_expired", 0x87, 0x0A, 0x9B, tlv(0x7C, tlv(0x82, proof)), status=PIV_EXPIRED)
    for slot in (0x9A, 0x9C):
        c.verify()
        c.ga(ED25519, slot, MESSAGE, status=PIV_EXPIRED)
    c.verify()
    never.verify(c.ga(ED25519, 0x9D, MESSAGE), MESSAGE)
    c.cmd("management_expired", 0x87, 0x0A, 0x9B, tlv(0x7C, tlv(0x80, b"")), status=PIV_EXPIRED)
    # Wrap the interval clock. The saturating boot clock must stay closed.
    idle(wire, (1 << 32) - WINDOW_MS)
    c.verify()
    c.ga(ED25519, 0x9A, MESSAGE, status=PIV_EXPIRED)


if __name__ == "__main__":
    with closing(Execution(sys.argv[1])) as wire:
        openpgp(wire)
        piv(wire)
