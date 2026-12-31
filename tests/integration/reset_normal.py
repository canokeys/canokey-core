#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Cross-applet reset regression for the combined host profile."""

import argparse

from card_test import connection
from openpgp_normal import Card as OpenPgp
from piv_normal import DEFAULT_ALGORITHMS, Piv, tlv

ADMIN = bytes.fromhex("f000000000")
OATH = bytes.fromhex("a0000005272101")


def admin(card):
    card.cmd("select_admin", 0xA4, 4, data=ADMIN)
    card.cmd("admin_verify", 0x20, data=b"123456", le=None)


def seed_piv(card):
    card.select()
    card.auth()
    card.generate(0)
    card.put(0x5FC105, tlv(0x53, b"throwaway certificate"))
    custom = bytearray(DEFAULT_ALGORITHMS)
    custom[1], custom[4] = custom[4], custom[1]
    card.cmd("custom algorithms", 0xEE, 2, data=bytes(custom), le=None)


def check_piv_reset(card):
    card.select()
    assert card.cmd("reset_algorithms", 0xEE, 1) == DEFAULT_ALGORITHMS
    card.cmd("reset_erased_key", 0xF7, 0, 0x9A, status=0x6A88)
    card.get(0x5FC105, status=0x6A82)
    card.verify()
    card.auth()


def run(wire):
    card = Piv(wire)
    pgp = OpenPgp(wire)
    admin(card)
    default_pass = card.cmd("default_pass", 0x43)
    card.cmd("seed_pass", 0x44, 1, data=bytes([2, 3]) + b"abc" + b"\0", le=None)
    card.cmd("select_oath", 0xA4, 4, data=OATH)
    card.cmd("seed_oath", 0x01, data=tlv(0x71, b"reset-test") + tlv(0x73, b"\x21\x06secret"))
    pgp.select()
    default_name = pgp.get(0x5B)
    pgp.verify()
    pgp.put(0x5B, b"Reset<<Regression")
    seed_piv(card)

    # ADMIN's per-applet reset needs authorization and must leave peers intact.
    card.cmd("select_admin", 0xA4, 4, data=ADMIN)
    card.cmd("unauthorized_piv_reset", 0x04, le=None, status=0x6982)
    admin(card)
    card.cmd("admin_piv_reset", 0x04, le=None)
    check_piv_reset(card)
    pgp.select()
    assert pgp.get(0x5B) == b"Reset<<Regression"
    seed_piv(card)

    # FB runs in the live PIV session. A failed mapping write must block
    # commands until SELECT reloads the committed state and finishes reset.
    for ref in (0x80, 0x81):
        for status in (0x63C2, 0x63C1, 0x63C0):
            card.cmd("block_credential", 0x24, 0, ref, b"0000000099999999", le=None, status=status)
    wire.command("FAIL_WRITE 16")  # PivConfig
    card.cmd("interrupted_piv_reset", 0xFB, le=None, status=0x6900)
    card.cmd("no_stale_mapping", 0xEE, 1, status=0x6900)
    check_piv_reset(card)
    seed_piv(card)

    # Factory recovery clears every enabled applet, not only ADMIN/PASS.
    card.cmd("select_admin", 0xA4, 4, data=ADMIN)
    for status in (0x63C2, 0x63C1, 0x63C0):
        card.cmd("block_admin", 0x20, data=b"000000", le=None, status=status)
    card.cmd("admin_already_blocked", 0x20, data=b"123456", le=None, status=0x6983)
    # A damaged issuer key would survive every replay. Reject the request
    # before publishing the reset marker or erasing the user's key.
    f9_record, reset_record = 0x29, 0x6F
    wire.command(f"RECORD {f9_record} ")
    card.cmd("invalid_issuer_record", 0x50, data=b"RESET", le=None, status=0x6900)
    assert wire.command(f"SIZE {reset_record}") == b"\xff" * 4
    assert wire.command(f"SIZE {f9_record}") == bytes(4)
    card.select()
    card.cmd("user_key_survives", 0xF7, 0, 0x9A)
    wire.command(f"REMOVE {f9_record}")
    card.cmd("select_admin", 0xA4, 4, data=ADMIN)
    card.cmd("factory_reset", 0x50, data=b"RESET", le=None)
    check_piv_reset(card)
    pgp.select()
    assert pgp.get(0x5B) == default_name
    pgp.verify()
    card.cmd("select_oath", 0xA4, 4, data=OATH)
    assert card.cmd("oath_empty", 0xA1) == b""
    admin(card)
    assert card.cmd("pass_empty", 0x43) == default_pass


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True)
    args = parser.parse_args()
    with connection(args.host) as wire:
        run(wire)
