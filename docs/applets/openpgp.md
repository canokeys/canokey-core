<!-- SPDX-License-Identifier: Apache-2.0 -->
# Rust OpenPGP implementation and normal validation

The optional `openpgp` core/FFI feature registers OpenPGP Card 3.4 at
`D27600012401`. The host `CANOKEY_PROFILE=openpgp` composition combines
ADMIN, PASS, OATH and OpenPGP. All CIU product presets include
OpenPGP. For focused diagnostic builds, see `firmware/product/README.md`
in the CIU repository.

## Responsibilities

All OpenPGP code is under `crates/core/src/applets/openpgp/`:

| Module | Responsibility |
| --- | --- |
| `domain.rs` | Algorithm identifiers, attributes and permitted key roles; no APDU/FFI |
| `protocol.rs` | APDU checks, status mapping and stream lifecycle |
| `service.rs` | Session grants, PIN transitions, key operations, UIF/counter policy; no APDU/SW |
| `key_commands.rs` | Key-command APDU checks, TLV input decoding and public-key response encoding |
| `data.rs`, `encoding.rs` | Data-object schema and bounded BER response encoding |
| `import.rs` | Incremental import schema: bounded envelope/descriptors, direct component writes |
| `pin.rs`, `repository.rs` | Durable retry mechanism and explicit versioned record codecs |

The common protocol crate owns APDU decoding, ISO chaining, BER length decoding
and the only GET RESPONSE cursor. Registry lends one session workspace to the
selected applet. FFI owns native pointers/volatile erasure; safe core forbids
unsafe code. The C primitive adapter has no APDU, PIN or file policy.

## Reading the protocol constants

`wire.rs` names command bytes and data-object tags; `data.rs` contains the
values advertised to host software. The values exclude their outer tag/length
unless explicitly described as a complete TLV. A capability flag is a protocol
promise: changing it requires checking the corresponding command implementation.

| Term | Meaning in this implementation |
| --- | --- |
| Historical bytes (`5F52`) | ISO 7816 card discovery information: card services, selection/chaining capabilities and life-cycle/status bytes. This is not a history of operations. |
| Extended capabilities (`C0`) | OpenPGP feature flags and limits: challenge/import/PIN-mode/algorithm support, byte limits, and unsupported secure-messaging/PIN-block/MSE features. The array in `data.rs` documents each field. |
| AID / DF name | Application identifier used to select the OpenPGP application; DF means dedicated file in ISO 7816 terminology. |
| DO / TLV | Data object / tag-length-value encoding. A tag names a protocol object, not a file offset. |
| PW1 / PW3 / RC | User PIN / administrator PIN / reset code. PW1 has separate signature and other-operation authorization references. |
| UIF | User Interaction Flag: the per-key touch policy and the card's supported input method. |
| SIG / DEC / AUT | Signature / decipher / authentication key roles. |
| CA fingerprint | Fingerprint of a certification-authority key, distinct from a fingerprint of one of the card's own keys. |
| PSO / MSE / SM | PERFORM SECURITY OPERATION / MANAGE SECURITY ENVIRONMENT / secure messaging. This profile implements PSO but advertises neither MSE nor SM. |

The state record shares its byte offsets with the RAM view in `repository.rs`.
Only the prefix through `USED_END` is persisted. `*_END` is an exclusive bound,
and `*_MAX` excludes the length byte.

## Protocol profile

Commands implemented: SELECT, SELECT DATA, GET DATA/NEXT DATA, VERIFY/logout,
CHANGE REFERENCE DATA, RESET RETRY COUNTER, INTERNAL AUTHENTICATE, PSO signature/
decipher, PUT DATA, IMPORT KEY, GENERATE/READ PUBLIC KEY, TERMINATE, ACTIVATE,
GET CHALLENGE, and CanoKey retry-limit command F2 (a vendor extension, not
part of OpenPGP Card 3.4). ADMIN 03 resets OpenPGP after
ADMIN authentication; the ADMIN factory-reset workflow also resets OpenPGP.

PW1, PW3 and reset-code comparisons follow the
[shared retry rules](../architecture/pin-mechanism.md#durable-retry-order).
`RESET RETRY COUNTER` returns `0x6982` for an unset reset code with
`P1=00` or missing PW3 authorization with `P1=02`.

Supported algorithms remain RSA-2048/3072/4096, P-256, secp256k1, P-384, P-521,
Ed25519/Ed448 for SIG and AUT, and X25519/X448 for DEC.
The Ed448 attribute is `16 2B 65 71` and X448 is `12 2B 65 6F`.
Import Ed448 as a 57-byte RFC 8032 seed and X448 as a 56-byte RFC 7748
little-endian scalar. Public keys use raw tag 86 values of the same widths.
SIG and AUT sign the supplied bytes with pure Ed448 and empty context, returning
114 bytes. DEC accepts a 56-byte peer key in A6/7F49/86 and returns the raw
56-byte shared secret.
RSA signatures use PKCS#1 v1.5 around host-provided `T`; the host constructs
and validates any DigestInfo because the card does not track a hash algorithm.
RSA import and private operations require an exact-width modulus and a
representative below that modulus. RSA decipher validates v1.5 padding.
Invalid decipher padding returns 6A80; primitive failures retain 6900. Short
Weierstrass digests are left-zero-padded to the native scalar width.
Following FIPS 186-5, P-256, secp256k1 and P-384 use the leftmost order-width
bytes of longer digests. P-521 accepts 1–66 bytes and rejects longer input;
a 66-byte value is converted to its leftmost 521 bits. Signatures are raw
r||s; ECDH consumes the nested
A6/7F49/86 object. OpenPGP X25519 imported scalars are big-endian integers, matching the native
representation (unlike the PIV import convention). Public values and shared
secrets use RFC 7748 little-endian wire order. Host tests check both the encoded public key
and the derived shared secret.

PW1 defaults to `123456`, PW3 to `12345678`; both start with three tries. Reset
code is initially unset. There is no KDF or enrollment procedure. PW1 grants
81 and 82 are distinct; successful verification of one retains the other.
Wrong verification revokes that PIN's grants. Empty VERIFY queries do not revoke
authorization. Default signing PIN policy consumes grant 81 for one signature.
Retry limits are 1..15; PIN lengths are 6..64 (PW1) and 8..64 (PW3/reset code).
Retries are charged durably before comparison and restored on a correct PIN.

Products with the `touch` feature advertise the button in `7F74` and support
per-key UIF policies disabled, enabled and fixed (`00`, `01`, `02`) in
`D6`–`D8`. USB uses the physical touch pad and the cache interval in `0102`.
PASS cannot replay a consumed gesture. A session reset or applet switch clears
the cache and grants. Reselecting the same AID retains grants.

A cancelled or expired UIF request returns `0x6600` (OpenPGP Card 3.4.1
§§4.4.3.6 and 7.9). The applet skips the private operation and leaves the
signature counter unchanged. A single-use PW1 signing grant has already
been consumed, so a retry requires verification.

Over NFC, CanoKey accepts a [tap during the first 15 seconds after power-on](../platform/nfc.md#openpgp-and-piv-tap-window)
for enabled and fixed UIF. This transport-specific behavior differs from the
button press described in OpenPGP Card 3.4.1 §4.4.3.6. It permits multiple
operations per tap. The USB cache setting cannot extend the window.

Products without a touch pad, including CanoKey Air, omit `7F74` and
`D6`–`D8` from the application and discretionary templates. Direct GET DATA
and PUT DATA for those objects and `0102` return `6A88`.

Constructed GET DATA objects retain their outer BER tag. The applet validates
P1/P2, lengths, algorithm attributes and UIF input indicators.

The vendor retry command is `00 F2 00 00 03 <PW1-limit> <RC-limit> <PW3-limit>`.
It requires a verified PW3 grant, accepts limits 1..15, resets PW1/PW3 to their
default values, preserves the reset-code value, and revokes session grants.
With authorization established, a body length other than three returns 6700;
an out-of-range limit returns 6A80. A failed persistence update returns 6900
and does not retain the prior grant.
Normal OpenPGP host regression exercises this command with a verified PW3 grant
and verifies the default PW3 afterward.
Crypto failures are reported internally as `Error::Crypto`, distinct from storage
failures; both retain the existing APDU status `6900` (unable to process).

## Streaming and memory

CCID advertises short APDU exchange only. It rejects extended encoding
with `0x6700` before OpenPGP dispatch, even within a 261-byte frame.
WebUSB and NFC accept extended encoding within their transport, session
and command limits. All three report chaining in `5F52`, leave the extended
length bit clear and omit `7F66`. Use ISO command chaining for large inputs
and GET RESPONSE for long replies across transports.

The shared workspace handles three request types.

- Small commands and RSA ciphertext use up to 544 bytes of session input
  including protocol framing.
- Certificates: up to 1152 bytes, appended to a dedicated object transaction
  after PW3 authorization. Atomic rename publishes only the final complete
  object; abort/reset leaves the previous certificate authoritative. Reads use
  storage ranges and GET RESPONSE, without a certificate-sized RAM allocation.
- Key import: at most 1400 encoded bytes; only a 48-byte structural prefix is
  collected. Descriptor lengths route each component directly into the shared
  key representation, across arbitrary frame boundaries. No whole encoded-key
  buffer or unauthenticated generic flash RX scratch exists. Final validation
  and publication happen once, after the complete envelope is consumed.

OpenPGP borrows the classic session workspace with 1288 bytes of key
material, 544 bytes of input and 528 bytes of output. The native ABI includes
a four-byte header that stays in RAM. ECC operations can use the tail of the
key buffer as scratch. Completion, abort and reset wipe key material. Pending
responses remain available until drained or closed.

Large responses retain the computed public key/signature once; GET RESPONSE
never repeats randomness, crypto or signature-counter updates. Metadata is a
bounded BER result; certificate responses are storage-backed.

During synchronous native crypto, CCID time extensions keep the link alive.
USB reset invalidates the transfer and main-loop cleanup revokes the session.

## Persistence and recovery

Records 4..13 map directly to hexadecimal filenames `04`..`0d`. State has
four flags, 60 CA-fingerprint bytes and five fields at fixed offsets
(439 bytes, format version 2). PUT DATA patches the affected field in place.
PIN records have four header bytes plus the actual PIN.
Certificates store only their contents.
The key record is a version-2 discriminator byte, explicit private components,
then a fixed 31-byte version/algorithm/origin/UIF/fingerprint/date/counter footer.
RSA imports accept a 1- to 4-byte big-endian public exponent and require all
six RSA components. The native backend validates the exponent and CRT values
before storage. RSA stores the exponent in four bytes and five
active-width components: 644/964/1284 material bytes for RSA-2048/3072/4096.
Including metadata, RSA-4096 occupies 1316 bytes. Metadata reads fetch the
discriminator and footer and check the exact complete record size; the native 1284-byte
key workspace is not a bound on the stored record. Generated and imported
RSA-4096 keys are exercised after host reset for signing, authentication and
decryption in `openpgp-normal`.
ECC stores only its private scalar. A new signing key and its zero
counter publish in one transaction. Successful signing persists its increment
before exposing the response; delivery failure does not roll the counter back.
At the 24-bit maximum, signing validates the durable metadata and skips
the unchanged counter write.
PIN verification patches only the retry byte, retaining the durable decrement
before comparison and the separate restore after success. Credential changes
still replace the complete record atomically.
Metadata patches leave the cold key prefix available for LittleFS block reuse.
Key staging batches all borrowed components in one synchronous open/write/close.
Atomic rename publishes the new record. Installation validates the state
before use. Key access checks the discriminator, footer and policy range
before loading private material. A card without a touch pad accepts only
disabled UIF. Invalid records return `6900` without automatic reprovisioning.

Multi-record reset marks the applet terminated first and clears that marker
last. ACTIVATE can recover an interrupted reset.

When the terminated marker is set, SELECT still succeeds so clients can
reach ACTIVATE. Ordinary commands return `6285` until ACTIVATE completes
recovery. Reselecting alone does not clear the marker.
Other unsupported PUT DATA object parameters return `6A86`, while unsupported
GET DATA references return `6A88`. ACTIVATE on an already active applet returns
`6985` without changing records. Key generation, reading and import accept
the optional `84 01 reference` CRT field; its value does not select a second
key because each outer role has one key. ECDH bodies shorter than eight bytes
return `6700`; malformed nested TLVs and point lengths return `6A80`. RSA
decipher distinguishes wrong ciphertext length (`6700`) from a wrong padding
indicator (`6A80`).

### Lifecycle cache and uncertain writes

The selected applet caches the durable terminated flag. Installation and reset
clear the cache. Selection loads the flag. Successful activation and termination
update it. PUT DATA may replace the shared state record and
invalidates the flag before mutation, as do termination and activation.
Any failed lifecycle write leaves the outcome unknown; the next command reloads
the durable flag and fails closed if that read fails. TERMINATE clears PIN and
touch grants before the write, including when persistence subsequently fails.
The `lifecycle_cache_reloads_uncertain_commits_and_revokes_grants` unit test
covers both applied and unapplied errors and counts backing reads.

## Validation scope

CTest `openpgp-normal` runs `tests/integration/openpgp_normal.py` with
independent host verification of key generation, import and private operations.
It also covers PINs, reset, multi-APDU RSA-4096 templates and 1 KiB certificates.
The [NFC tests](../platform/nfc.md#validation) check the tap deadline,
single-use PW1 grant and signature counter.

The CIU runners `tools/hil/openpgp_smoke.py` and
`tools/hil/openpgp_persistence.py` require a dedicated device with default
PINs. They reset OpenPGP and clear throwaway credentials on success.
The persistence runner cycles CIU power. Physical touch needs a separate run.
