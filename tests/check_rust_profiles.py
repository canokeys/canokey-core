#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Compile supported applet profiles and every USB interface combination."""
import itertools
import pathlib
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[1]
PROFILES = {
    "none": (),
    "admin-pass": ("admin", "pass"),
    "oath": ("admin", "pass", "oath"),
    "openpgp": ("admin", "pass", "oath", "openpgp"),
    "piv": ("piv",),
    "ctap": ("admin", "ctap"),
    "full": ("admin", "pass", "oath", "openpgp", "piv", "ctap", "ndef"),
}
CROSS_APPLET_PROFILES = {
    "ctap-pass": ("ctap", "pass"),
    "oath-pass": ("oath", "pass"),
    "admin-ctap-pass": ("admin", "ctap", "pass"),
    "admin-ndef": ("admin", "ndef"),
    "admin-piv": ("admin", "piv"),
    "admin-openpgp": ("admin", "openpgp"),
    "pass-piv": ("pass", "piv"),
    "pass-openpgp": ("pass", "openpgp"),
}


def check(name, features):
    print(f"Checking {name}: {','.join(features)}", flush=True)
    subprocess.run(
        ["cargo", "check", "-p", "canokey-ffi", "--no-default-features",
         "--features", ",".join(features)], cwd=ROOT, check=True,
    )


def main():
    for name, applets in {**PROFILES, **CROSS_APPLET_PROFILES}.items():
        for backend in ("static-backend", "dynamic-backend"):
            check(f"{name}/{backend}", (backend, *applets))
    for applet in ("admin", "pass", "oath", "openpgp", "piv", "ctap", "ndef"):
        check(f"standalone/{applet}", ("static-backend", applet))
    for enabled in itertools.product((False, True), repeat=3):
        interfaces = tuple(feature for feature, on in zip(
            ("usb-webusb", "usb-hid", "usb-keyboard"), enabled) if on)
        check(f"usb/{enabled}", ("static-backend", "usb-device", *interfaces))
    check("nfcc", ("static-backend", "device-runtime", "nfc", "usb-webusb",
                   "usb-hid", "usb-keyboard", *PROFILES["full"]))
    check("restricted", ("static-backend", "ctap-restrict-algorithms"))
    # The keyboard pulls in the USB device runtime and arbitrates with HID only
    # when that transport exists; the storage fixture builds without applets.
    check("usb/ccid", ("static-backend", "usb-ccid"))
    check("usb/keyboard", ("static-backend", "usb-keyboard"))
    check("usb/keyboard-ctap", ("static-backend", "usb-keyboard", "ctap"))
    check("storage-fixture", ("static-backend", "storage-fixture"))


if __name__ == "__main__":
    main()
