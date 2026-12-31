<!-- SPDX-License-Identifier: Apache-2.0 -->
# OATH implementation and normal validation

The OATH applet implements HOTP and TOTP with the command set below.
It uses the [YKOATH protocol](https://developers.yubico.com/OATH/YKOATH_Protocol.html)
for credential operations. Reset requires an authenticated ADMIN session.
The OATH AID does not implement unauthenticated RESET (`00 04 DE AD`).

## Command coverage

OATH AID is `A0000005272101`. Commands use CLA 00 (10 for ISO command chaining).
Except SELECT, VALIDATE and the YubiKey compatibility routes, an installed
access code requires successful OATH authentication; ADMIN PIN is separate.

| Command | Parameters/body | Implemented behavior |
| --- | --- | --- |
| SELECT A4 | P1=04, P2=00, AID | Platform-configured version, stable handle and, when locked, challenge and algorithm |
| PUT 01 | P1/P2=0, name/key, optional properties/counter | Create or replace by name with the supplied key, type, digits, properties and initial counter |
| DELETE 02 | P1/P2=0, name | Clear PASS references before removing the record |
| RENAME 05 | P1/P2=0, old/new names | Preserve ID, position and counter. An occupied destination returns `0x6985` |
| SET CODE 03 | P1/P2=0, key/challenge/proof to set, empty body or only `73 00` to clear | Set or clear the 16-byte access key |
| VALIDATE A3 | P1/P2=0, proof/host challenge | Session grant and mutual HMAC-SHA1 proof |
| LIST A1 | P1/P2=0, empty body | Name/type metadata in insertion order |
| CALCULATE A2 | P1=0, P2=0/1, name/challenge | Full/truncated digest; durable HOTP preincrement; touch policy |
| CALCULATE ALL A4 | P1=0, P2=0/1, challenge | Bounded pages, HOTP and touch markers; full/truncated TOTP |
| SEND REMAINING A5 | Existing continuation | A5/61FF page cursor; no repeated completed calculation |
| SET DEFAULT 55 | P1=1/2, P2=enter 0/1, exactly one NAME | Bind a HOTP stable ID to PASS |
| YubiKey 01 | P1=10/30/38, P2=0 | Serial / PASS HMAC slot 1/2, before OATH authentication gate |
| ADMIN RESET OATH 05 | ADMIN selected and verified | Clear PASS OATH bindings, records and access code; regenerate handle |

After authorization and parameter checks, extra bytes in SET CODE, SET DEFAULT
or LIST return `0x6700` before changing the access key, binding a PASS slot or
starting enumeration.

HOTP and TOTP support SHA-1, SHA-256 and SHA-512. Names and keys are
1–64 bytes, digits 4–8, and ordinary TOTP challenges 1–8 bytes.
Properties use raw tag 78 plus flags, not a BER length. HOTP initial counter
zero calculates counter one first, committing the increment before HMAC.
HOTP CALCULATE ignores bytes after NAME, including the timestamp sent by
ykoath; those bytes never replace the durable counter. SET CODE uses a
length-delimited host nonce within the existing command buffer, including
ykoath's 16-byte nonce, rather than the 1–8-byte TOTP challenge restriction.
The new-key HMAC proof and existing access-code authorization remain required.
VALIDATE preserves the current SELECT challenge so a client may authenticate
again after a failed proof, matching the legacy applet. Every failed proof
revokes the access grant. A new SELECT generates a new challenge and clears
authorization, so the previous selection's proof is not accepted.
VALIDATE has no retry limit, matching YubiKey OATH. For password-derived
access codes, the guessing cost depends on the host's PBKDF2 derivation.

Only Increasing (`0x01`) requires an eight-byte, unsigned big-endian TOTP
challenge strictly above the stored value. PUT initializes this value to
zero. CALCULATE and CALCULATE ALL reject equal or smaller values with
`0x6982`. Before emitting the first page, CALCULATE ALL checks all eligible
credentials so a replay cannot advance earlier entries. HOTP and
touch-required entries return markers and consume no challenge.

Each accepted counter is committed before HMAC. A storage or crypto failure
aborts the continuation. Prior commits survive, including those on earlier
pages. After an interrupted calculation, use a fresh higher challenge.

The adapter owns at most 288 command bytes and a 256-byte response page.
GET RESPONSE consumes prepared bytes; A5 advances the applet cursor. No full
credential table is allocated. CMake passes CANOKEY_OATH_VERSION from the same
release configuration used by C; core/build.rs validates it and generates the
three SELECT bytes. Standalone builds without a release configuration use
development version 0.0.0, matching the common version policy.

## Storage and presence

- `02`: version/key-present/handle8, followed by access-key16 only when set
  (10 or 26 bytes).
- `03`: literal `OAT3` header, a big-endian next-ID lower bound, then packed
  entries: big-endian ID4, version2/name-length/key-length/type/digits/
  properties (six bytes), the name, the key and moving-factor8, with no padding
  to the 64-byte name and key limits. A typical 24-byte name with a 20-byte
  key stores 62 bytes instead of a 146-byte fixed slot.
- Insertion appends one entry and assigns `max(next, largest live ID + 1)`,
  never `u32::MAX`. Deletion raises the stored lower bound above the
  deleted ID. Only a full OATH reset clears the ID history.
- Same-name PUT and RENAME preserve the entry's ID and enumeration position.
  Both operations and DELETE publish a staged copy by atomic rename.
  A failed staging write leaves the original credential intact.
- Before replacing or deleting a credential, `flows/oath_pass.rs` clears
  all matching PASS bindings in one write. A failed unlink stops the
  operation. If the subsequent OATH write fails, the old credential remains
  unbound. Binding a replacement HOTP credential requires SET DEFAULT again.
- `00`: two compact PASS slots. OATH slots store ID and display name, never
  the key. No previous-format upgrade path is included.
- Insertion is one append patch and counter updates patch eight bytes. The CIU
  backend uses one LittleFS open/write/close transaction, relying on its
  copy-on-write data and atomic metadata commit. LittleFS can still copy the
  suffix after an early-file write; this is not an eight-byte physical Flash
  write guarantee. Staged rewrites copy the file through 256-byte stack
  chunks into the staging file. File caches are word aligned. OATH keeps no
  space reserve of its own: the platform storage backend admits insertion and
  staged rewrites and reports `StorageError::NoSpace`, which OATH returns as
  `0x6A84`. The CIU backend reserves room for the largest record copy, which
  allows a later staged rewrite within that size. A failed mount of an
  initialized volume stops startup. Uncertain writes disable storage until remount.

On USB the applet waits up to 30 seconds for a fresh press and release.
A consumed OATH touch cannot also trigger PASS output.

## Validation

CTest's `oath-normal` runs the Python APDU oracle against `oath-host`. The
`virtual-oath-regressions` suite exercises the PC/SC driver. The CIU HIL guide
documents the physical command and persistence tests. They reset OATH/PASS
and use throwaway credentials on a dedicated DevKit. The persistence test
checks the access key, HOTP counter and PASS binding across reset and CIU
power off/on, and verifies revocation of the session grant.
Host keyboard fixtures verify HID bytes. Physical typing requires a
separate device run.

## Command admission and continuation

- SELECT starts a new OATH challenge/validation exchange. With an access code,
  even same-AID reselection requires VALIDATE again. This is intentionally
  distinct from ADMIN's same-AID PIN grant preservation. The host must not
  treat fetching a fresh challenge as authorization to calculate.
- VALIDATE without an installed access code is typed AccessCodeMissing and
  maps to 6984. An incorrect proof remains 6A80; unrelated Invalid errors are
  not globally remapped.
- RENAME resolves the old name before testing the new name. When both are
  invalid, old-name absence wins (6984). No C error-priority compatibility is
  promised where the protocol does not specify it.
- A5 requires P1=P2=0 and an empty body. LIST/CALCULATE ALL page generation is
  bounded by Le. After a complete page ending in 61FF, GET RESPONSE returns
  6986, while A5 advances the applet cursor. GET RESPONSE remains available
  for ISO-fragmented prepared replies such as SELECT. These are separate
  continuation mechanisms, not interchangeable aliases.
- Executing a new non-A5 OATH command cancels the old applet page cursor; an
  execution error also abandons it. Parsing an incomplete transport command
  is not itself a successful applet operation.
- CALCULATE parses the challenge before asking for touch. presence_attempted
  marks input consumed by a wait, including failed waits, so the same gesture
  cannot later cause PASS typing.

## Malformed input compatibility

KEY and challenge TLVs reject an impossible declared length with `6A80` before
reading the value; a valid declared length with missing bytes returns `6700`.
This preserves legacy status precedence without out-of-bounds access. The
`virtual-oath-regressions` host suite includes the legacy literal vectors,
failed counter commits, PASS configuration and persistence. Repository tests
cover the admission reserve and preserve existing records when staging fails.
