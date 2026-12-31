#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Compile supported applet profiles, interface combinations and their unit tests.

Every combination builds the library and its unit tests: test-only helpers have
their own feature gates and break independently of the product build."""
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


def check(name, features, package="canokey-ffi"):
    print(f"Checking {package} {name}: {','.join(features)}", flush=True)
    subprocess.run(
        ["cargo", "check", "-p", package, "--lib", "--tests", "--no-default-features",
         "--features", ",".join(features)], cwd=ROOT, check=True,
    )


def check_ctap_transports():
    # Standalone HID can coexist with NFC without the full USB device stack
    # or the wired ADMIN settings. Check Cargo's resolved Core capabilities.
    for interfaces, expected in (
        ("nfc,ctap", {"ctap-nfc"}),
        ("nfc,usb-hid", {"ctap-nfc", "ctap-usb"}),
        ("nfc,usb-device,ctap", {"ctap-nfc", "ctap-usb", "usb"}),
    ):
        features = subprocess.check_output(
            ["cargo", "tree", "-p", "canokey-ffi", "--no-default-features",
             "--features", interfaces, "--edges", "normal", "--invert", "canokey-core",
             "--depth", "0", "--format", "{f}"], cwd=ROOT, text=True,
        )
        actual = set(features.strip().split(",")) & {"ctap-nfc", "ctap-usb", "usb"}
        if actual != expected:
            raise SystemExit(f"{interfaces}: expected {sorted(expected)}, got {sorted(actual)}")


def check_pass_requires_hmac():
    # A different workspace member can enable the PASS contract without
    # selecting the matching implementation in the native backend.
    result = subprocess.run(
        ["cargo", "check", "-p", "canokey-crypto-backend", "--lib",
         "--no-default-features", "--features", "canokey-platform-api/pass"],
        cwd=ROOT, text=True, capture_output=True,
    )
    if result.returncode == 0:
        raise SystemExit("PASS compiled without its HMAC provider")
    if "E0046" not in result.stderr or "hmac_sha1" not in result.stderr:
        raise SystemExit(result.stderr)


def main():
    check_ctap_transports()
    check_pass_requires_hmac()
    for name, applets in {**PROFILES, **CROSS_APPLET_PROFILES}.items():
        for backend in ("static-backend", "dynamic-backend"):
            check(f"{name}/{backend}", (backend, *applets))
    for applet in ("admin", "pass", "oath", "openpgp", "piv", "ctap", "ndef"):
        check(f"standalone/{applet}", ("static-backend", applet))
    for enabled in itertools.product((False, True), repeat=3):
        interfaces = tuple(feature for feature, on in zip(
            ("usb-webusb", "usb-hid", "usb-keyboard"), enabled) if on)
        check(f"usb/{enabled}", ("static-backend", "usb-device", *interfaces))
    check("nfcc", ("static-backend", "device-runtime", "touch", "nfc", "usb-webusb",
                   "usb-hid", "usb-keyboard", *PROFILES["full"]))
    # Contactless-only product: no USB interface and no PASS keyboard output.
    check("card", ("static-backend", "device-runtime", "nfc", "admin", "oath",
                   "openpgp", "piv", "ctap"))
    # Each interface, fixture and runtime feature alone and with representative
    # applet sets; transports and fixtures carry their own feature gates. The
    # device runtime needs a transport, so it is checked with each one.
    for feature in ("usb-ccid", "usb-hid", "usb-keyboard", "usb-webusb", "usb-device",
                    "nfc", "storage-fixture", "callback-provider",
                    "device-runtime,usb-device", "device-runtime,nfc"):
        for applets in ((), ("ctap",), ("pass",), PROFILES["full"]):
            check(f"interface/{feature}", ("static-backend", *feature.split(","), *applets))
    # crypto-backend compiles each Crypto method under the trait's applet gate.
    for applet in ("pass", "oath", "openpgp", "piv", "ctap"):
        check(f"applet/{applet}", (applet,), "canokey-crypto-backend")


if __name__ == "__main__":
    main()
