<!-- SPDX-License-Identifier: Apache-2.0 -->
# Shared PIN mechanism

ADMIN, OpenPGP and PIV share credential comparison and durable retry
accounting in `crates/core/src/mechanisms/pin.rs`. Each applet owns input
validation, status words and session grants.

`Credential` borrows an encoded record, a secret byte range, a counter
offset and a retry limit. The counter must lie outside the secret range.
A synchronous storage callback persists retry changes without re-entering
the session. Updates use the caller's record buffer.

## Durable retry order

Verification commits the decrement before comparing the credential. An
interrupted attempt can consume a retry even before comparison. A successful
comparison commits the restored limit before the caller can grant authorization.
Either commit failure returns `Persistence`.

| Comparison result | APDU status | Persistent effect |
|---|---|---|
| Mismatch with attempts left | `0x63Cx` | Keep the decrement. The low nibble gives the remaining attempts. |
| Last mismatch | `0x63C0` | Keep the decrement to zero. |
| Already blocked | `0x6983` | Skip comparison and writes. |

ADMIN checks length before loading the record. OpenPGP checks blocking
before length. PIV checks the command length, then blocking, then PIN format.

## Storage and authorization

ADMIN and OpenPGP store a four-byte header (version, length, remaining
attempts and limit) followed by the credential. Replacement resets the
counter in the same atomic write. ADMIN requires 6–64 bytes and a limit
of 3. An empty OpenPGP reset code stays disabled with zero remaining
attempts even when its limit changes.

PIV reloads the [PIN/PUK pair](../applets/piv.md#storage-and-lifecycle-design)
for each credential operation. Verification patches only the selected retry
byte. Changes and unblocks publish the entire record atomically after
verification. Each applet wipes its record buffer even on partial reads.
Session grants are never serialized.
