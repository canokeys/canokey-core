<!-- SPDX-License-Identifier: Apache-2.0 -->
# ADMIN and PASS

ADMIN retains wire parsing and grant checks and delegates typed CTAP/NDEF
administrative operations to their owning services. Reset actions route through
`flows/factory_reset.rs`; runtime verifies presence and revokes sessions first.
`flows/credential_output.rs` handles both static password and OATH HOTP output.

The default ADMIN PIN is `123456` and has three retries.

## Product capabilities

Two Core features select commands that only some products provide. Without
them the instructions are absent and return 6D00 after authentication (6982
before), and the configuration parameters return 6A86.

| Feature | Commands |
| --- | --- |
| `pass` | PASS slots (`43`, `44`, `13`), keyboard layout (`45`–`47`), OATH HOTP binding and HMAC challenge-response through PASS slots |
| `usb` | NFC switch (`14`), LED and WebUSB settings (`40 01`, `40 05`) |

PASS output exists only as USB keyboard typing, so CIU products enable `pass`
with the keyboard interface. The contactless-only CanoKey Air enables neither
feature: it has no LED, touch sensor or USB connector, and its NFC interface
cannot be switched off. Its configuration readback reports LED and WebUSB as 0.
The `touch` feature selects the five-gesture factory reset policy. Without it,
reset requires an NFC power-on grant. All products support the ROM handoff
(`FF FF`). The platform determines whether a resident bootloader is available.

## Implemented protocol

ADMIN AID is `F0 00 00 00 00`. The commands in this table use CLA and P2
both set to `0x00`. The runtime handles SELECT and GET RESPONSE.

| INS | P1 | Body | Preconditions and result |
| --- | --- | --- | --- |
| 07 | 0 | Empty | ADMIN grant, NDEF enabled in the build. Restore the default NDEF message and permissions |
| 08 | 0 or 1 | Empty | ADMIN grant, NDEF enabled in the build. Allow writes (0) or make NDEF read-only (1) |
| 20 | 0 | Empty | 9000 if authorized, otherwise 63Cx; does not revoke a grant |
| 20 | 0 | PIN, 6–64 bytes | Verify, restore retry count durably, grant this session |
| 21 | 0 | New PIN, 6–64 bytes | ADMIN grant; replace PIN/reset retries, revoke grant |
| 41 | 0 or 1 | Empty | Return storage usage by volume (0) or by applet (1) |
| 42 | 0 | Empty | Return the six configuration bytes |
| 43 | 0 | Empty | ADMIN grant; return two slot descriptions without secrets |
| 44 | 1 or 2 | `00`, `02 length password enter`, or `03 14 key20` | ADMIN grant; atomically replace slot configuration |
| 13 | 0 | Empty | ADMIN grant; atomically clear both PASS slots |
| 50 | 0 | ASCII `RESET` | Locked PIN and strong presence; reset compiled applets, user switches and ADMIN PIN |

Verification checks the input length first. It persistently decrements the retry
counter before comparing the PIN to prevent a power cut from bypassing the
charge. A match restores the retry limit before granting authorization. The
prepaid decrement costs one extra Flash write on success. A storage error
revokes authorization. Wrong PIN returns `63Cx`, with `6983` when blocked.

## Records and backend

All byte encodings are independent of C layout and CPU endianness:

- `01`: version, PIN length, retries and limit, followed by the actual PIN
  bytes (10 bytes for the default PIN). No hashing, salt or KDF is added.
- `00`: two fixed 72-byte version-3 PASS slots, each containing its
  four-byte header and zero-padded payload. OATH bindings add a four-byte stable ID.
  The record is always 144 bytes.
- `t`: atomic-replacement temporary file; close then rename. The current
  record is atomically replaced for initialization and PIN changes. Retry updates
  and PASS slot changes use atomic LittleFS patches. Failed mutations invalidate cached state;
  uncertain storage errors disable backend access until reboot.

Only NotFound creates the default PIN. Invalid records and I/O errors fail
closed. This preserves C's missing-record initialization policy but does not
detect malicious deletion with raw Flash access. Provision fresh storage;
compatibility with previous C or Rust layouts is not supported.
The PASS service creates a missing record during installation. A single-slot
change patches 72 bytes; clearing or unlinking both slots publishes one atomic
144-byte patch. A failed mount on an initialized device never triggers formatting. The file cache is
aligned to four bytes because CIU page programming reads words, including
non-inline file payloads.

## Storage usage response

ADMIN `00 41 P1 00` accepts an empty body and P1 0 or 1. P1 0 requires
Le of at least 2 and returns physically allocated KiB and total KiB, each
rounded down and encoded as a single byte. P1 1 requires Le of at least 48
and returns eight six-byte entries in `ID | flags | size_be32` order, with
size measured in bytes.

| ID | Attribution | Record IDs (hexadecimal) |
| --- | --- | --- |
| 1 | ADMIN | `0x01` |
| 2 | OpenPGP | `0x04..0x0D` |
| 3 | PIV | `0x0E..0x4C` |
| 4 | OATH | `0x02..0x03` |
| 5 | CTAP | `0x4D..0x6C` |
| 6 | NDEF | `0x6D..0x6E` |
| 7 | PASS | `0x00` |
| 0 | System overhead (last entry) | Physical allocation minus attributed sizes |

Applet sizes sum logical record lengths, not their allocated filesystem pages.
The breakdown makes one `Storage::record_sizes` pass; directory-backed
platforms implement it with a single scan rather than one lookup per ID.
Flag `0x01` means at least one record in that namespace is missing; optional
records and unused CTAP resident groups count, so this flag does not indicate
corruption.
Other flag bits are zero. The final system entry has zero flags and includes
filesystem metadata, page slack and allocation for unrecognized and temporary
files. Its size saturates at zero if attributed sizes exceed physical usage. A storage error other than
missing, or physical usage exceeding total capacity, returns `0x6900`.

## Command admission

The command and status contracts follow the published ADMIN protocol and the
product extensions below.
[Admin Applet protocol](https://docs.canokeys.org/development/protocols/admin/)

- Unknown instructions return 6982 without ADMIN authentication and
  6D00 after authentication, preserving legacy precedence. Implemented protected
  commands retain their command-specific P1/P2 and length validation order.
- Same-ADMIN SELECT preserves the grant. Unknown AID or invalid SELECT P2 does
  not discard the selected applet. Switching applets revokes ADMIN grants.
  Applet-specific SELECT authentication remains the applet's responsibility.
- Missing Le means the bounded response is returned immediately; explicit
  short Le uses GET RESPONSE. This covers Read Pass Config, whose published
  description does not require an Le field. Future commands with documented
  minimum Le requirements must enforce those in their own adapters.
- Backend failures map to 6900; semantic validation errors retain their specific
  protocol status. Response storage is sized for two maximum OATH descriptions
  (134 bytes).
- Factory Reset (50): P1/P2=0, exactly ASCII RESET, locked PIN required. On products
  with `touch` this command requires a wired connection. Rust prompts five fresh short
  press/release gestures, each within a two-second blinking window, separated
  by two seconds. C supplies only raw LED/input/time and CCID keepalive.
  Without `touch`, strong presence consumes the one-time UP of the current NFC
  power-on, the grant CTAP uses (120 s on the device clock). The holder
  removes the card and presents it again, then sends the reset before any
  other operation that needs UP. Failure returns 6982.
  After authorization, Core revokes sessions and checks the PIV F9 key
  metadata if present. Unreadable or malformed metadata returns `6900`
  before any user data is erased. Core then atomically publishes record
  `0x6F`. The nine bytes are the four serial bytes, a validity byte (0 or 1)
  and the native-endian CKCF CRC of the first five bytes. An unset serial
  remains writable. A personalized all-zero serial stays write-once.
  Admission failure returns `6A84` before any reset mutation.

The command and boot both validate the record before resetting all compiled
applets. Only FIDO and PIV F9 attestation keys and certificates survive along
with the serial and its validity. Core restores default PIV algorithm IDs,
F9 label and policies, CTAP SM2 IDs, PASS and all user settings. It rebuilds
CKCF from defaults with INITIALIZED set, preserves the current loader word
and verifies the complete page. The default ADMIN PIN and retry limit are
restored last, before deleting the record. A pending record authorizes
replay without another gesture and blocks service until removal succeeds.
Boot handoff and first initialization are separate operations.

### Deliberate strictness and output policy

Static with-enter flags are restricted to 0/1. Extra command bytes and reserved
P1/P2 values are rejected; legacy C acceptance is not a requirement. Password
storage is length-delimited; NUL has no HID mapping and is skipped rather than
terminating the rest of the output. PASS HMAC type 03 and its OATH-selected
compatibility route are supported product extensions.

Keyboard gestures require at least 30 ms; 500 ms selects the long slot. Contacts
in the first 1.5 seconds after power-on are ignored and must be released before
arming. While an APDU command chain or response is pending, a PASS gesture is
discarded and requires a new touch. While keyboard output is active (including
its final report release), new ordinary APDUs return 6985. Link reset cancels
output and authentication. Busy requests do not queue secret text.

One short or long gesture can wait for active text and its final key release
to finish. A later gesture replaces the pending one. The firmware reads the
slot only when it can start typing. Cancellation, reset or another operation
claiming presence clears both pending and active output.

### Onscreen keyboard toggle

The USB keyboard uses one application collection without Report IDs. Its
eight input bytes hold modifiers, a reserved zero, five keycodes and a final
byte with Consumer AL Keyboard Layout (`0x0C/0x01AE`) in bit 0. Apple maps
this usage to Toggle Onscreen Keyboard (Accessory Design Guidelines, Table
14-3). LED output uses bits 0–4 of one byte over interrupt OUT or SET_REPORT
(`wValue=0x0200`).

With PASS enabled, the legacy `FF EE FF EE` command works in any applet and
accepts command data. It requires no ADMIN PIN or touch and bypasses the
startup delay. After frame validation it replaces queued text, completes any
outstanding key release, then sends `00 00 00 00 00 00 00 01` followed by
eight zero bytes. The PASS output byte `0x03` requests this same toggle
before character lookup.

## Device configuration and keyboard layout

Rust retains the native-endian 512-byte platform configuration format, including
CRC, loader-word exclusion and write-once serial at bytes 16..20. ADMIN `30 00 00`
requires authorization and four serial bytes; `32 00 00` reads four bytes with
Le >= 4. Missing or invalid identity reads as zeros; a second serial write returns
6985. Config updates preserve serial, keyboard and algorithm fields.

Authenticated ADMIN `40 P1 P2` requires an empty body. For LED (`0x01`),
NDEF (`0x04`) and WebUSB landing page (`0x05`), P2 must be `0x00` (off)
or `0x01` (on). The applet switches (`0x06`) accept a six-bit mask
(`0x00`–`0x3F`). Invalid parameters return `0x6A86`. Unexpected data
returns `0x6700` before any configuration update.

Authenticated ADMIN `45 00 <layout>` writes exactly 256 bytes, one
`{modifier, usage}` pair per ASCII value. It accepts a short-APDU command chain,
using the shared session workspace until the final command validates and commits
one configuration page. `46 00 00` (Le >= 1) reads the layout ID; `46 00 01`
(Le >= 256) reads the table. Both require an empty command body and return 6A88
when no layout is installed. `47 00 00`, with an empty body, clears the layout.
All three commands require ADMIN authorization. A configured usage of zero
suppresses that character; clearing the table restores the built-in US layout.
The loader word, serial and optional algorithm TLVs survive layout updates.

ADMIN command and response data borrow the existing session workspace. They do
not add a keyboard-table cache or enlarge the transport APDU buffer. Unit tests
cover literal legacy page offsets and zero-usage behavior; the combined native
fixture verifies APDU chaining, persistence, grant revocation and clear/readback.

`31 <kind> 00` exposes firmware version (kind 0), product name (1) or core
revision (2); `32 01 00` exposes the 13-byte chip ID. These read-only commands
need no authorization and accept no data. Responses truncate to Le and do not
create pending GET RESPONSE data. The board supplies only raw metadata and chip
bytes; Rust validates command shape and bounds the response.

### Boot handoff

Authenticated vendor command `FF FF <P2>` requires the exact 15-byte literal
`D3549Fa2dcb$23n` and hands the next start to a loader. P2 is a bit set:

| P2 | Target | Configuration page |
| --- | --- | --- |
| `00` | Mask-ROM USB loader at the next power-on | Loader word set; other bytes kept, including corrupt metadata |
| `01` | Mask-ROM USB loader at the next power-on | Erased except the loader word |
| `04` | Resident bootloader after this response | Kept |
| `05` | Resident bootloader after this response | Erased after download mode is confirmed |

Bit 0 clears the configuration page; the next application start formats
storage and loses serial, keyboard and other metadata. Bit 2 selects the
resident bootloader (CKBL on CanoKey Air) instead of the ROM loader. Bit 1
stays reserved: development firmware used `02` to lock a card permanently.
Other P2 values and payloads return 6A86.

The ROM handoffs work on every product and do not reset; a contactless-only
card needs a USB fixture for the ROM loader. A resident-bootloader handoff
commits its boot mode before the reply, then resets after the final response
or link loss. Products without a resident bootloader return 6A86, and a
permanent application returns 6985 before touching the configuration. Missing
recovery capability and storage failures return 6900. A failed mode write
leaves configuration untouched. If the subsequent configuration erase fails,
download mode is already committed. After either write failure the device
still resets after the response or link loss. Neither `04` nor `05` erases
the filesystem. Use CKBL ERASE to wipe old data before reprovisioning.

Unit tests cover the P2 bits, raw-page preservation, write failures and
permanent mode. Host APDU tests cover authentication and parameter rejection.
