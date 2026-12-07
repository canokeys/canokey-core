<!-- SPDX-License-Identifier: Apache-2.0 -->
# Independent Rust PIV

The `piv` feature implements the commands and algorithms in the C PIV applet
(`applets/piv/piv.c`, `piv-attestation.c`, and `include/piv.h`). Rust owns command
parsing, authorization, object/key storage, policy, and certificate encoding.
`crates/crypto-backend/c/key_crypto.c` and `piv_crypto.c` expose cryptographic
primitives only; the independent firmware does not link C applets or their
dispatcher.

## Command coverage

| Command | Shape / authorization / effects |
|---|---|
| SELECT | Full 11-byte AID, nine-byte right-truncated AID, or legacy five-byte RID; other prefix lengths are rejected; repeated selection preserves PIN/PUK and management authorization, abandons transient streams and challenges. |
| VERIFY / logout | `20 00 80` with eight bytes verifies PIN; empty queries status. `20 FF 80` revokes PIN authorization. |
| CHANGE REFERENCE DATA | `24 00 80/81`, old and new eight-byte PIN/PUK. |
| RESET RETRY COUNTER | `2C 00 80`, eight-byte PUK and new PIN; does not grant PIN authorization. |
| GET CHALLENGE / version / serial | `84`, `FD`, `F8`, zero P1/P2. Versions come from the same CMake release fields as C. |
| GET / PUT DATA | `CB/DB 3F FF`, `5C <tag>`; PUT requires management authorization. PIN protects biometric and printed objects. |
| GENERAL AUTHENTICATE | `87 <algorithm> <slot>`, `7C` template; key-specific PIN and touch policies. AES-192 external and mutual management authentication use slot 9B, P1=00/0A. |
| GENERATE | `47 00 <slot>`, `AC {80 <algorithm>, [AA <PIN policy>], [AB <touch policy>]}`; management authorization. |
| IMPORT | `FE <algorithm> <slot>`, incremental native PIV component TLVs and optional AA/AB policies; management authorization. |
| Management-key rotation | `FF FF FF/FE`, `0A 9B 18 <24 bytes>`; management authorization, FE enables mandatory touch. |
| Metadata / directory | `F7 00 <reference>` or `F7 01 00`; public keys, policies, origin, default-credential and retry information. |
| Container name | `F5 00/01 <slot>` reads/writes up to 78 bytes of valid UTF-16LE; writes require management authorization and nonempty names must be unique. |
| Move / delete | `F6 <destination/FF> <source>`; management authorization, ordinary slots only, certificates stay in place. |
| Retry limits | `FA <PIN limit> <PUK limit>`, empty body; both management and PIN authorization, limits 1..15, resets credentials and revokes grants. |
| Factory reset | `FB 00 00`, empty body; requires both PIN and PUK blocked. Preserves F9 key/certificate and algorithm mapping. |
| ADMIN PIV reset | In ADMIN, `04 00 00`, empty body, verified ADMIN PIN; revokes PIV session grants and resets PIV credentials/ordinary keys/objects. Preserves F9 and algorithm mapping. |
| Algorithm mapping | `EE 01/02 00` reads/writes the 16-byte configuration; writes require management authorization. |
| Attestation | `F9 <slot> 00`, empty body; generated keys only, no authentication, P-256 F9 signer and provisioned F9 certificate required. |

Ordinary asymmetric slots are 9A/9C/9D/9E and 82..95; F9 accepts P-256 and
remains signing-only. PIN policies are never/once/always (1/2/3); defaults are
always for 9C, never for 9E/F9, once elsewhere. Touch policies are never/always/
cached (1/2/3), with the C 15-second cache. A request owns its gesture so PASS
cannot reuse a touch consumed by PIV.

RSA IMPORT rejects zero-length or oversized integer components with `6A80`,
matching the native parser. Truncated AA/AB policy fields in IMPORT or GENERATE
return `6700`. Failed requests preserve the previous key and policies;
`piv-normal` checks metadata preservation and independently verifies a subsequent
private operation with the original key.

Mutual management authentication accepts the optional empty `82 00` response
placeholder alongside the witness and host challenge, as in the native applet.
AES-192 uses algorithm ID `0A`; `08` is not an AES-192 alias.

## Algorithms and streaming

RSA-2048/3072/4096 support key generation, validated CRT import, public export,
and raw private operations. P-256, secp256k1, P-384 and P-521 support generation,
scalar import, DER ECDSA signatures and ECDH. ECDSA digest integers are
left-padded to curve width, including C's P-521 leading-byte convention.
Ed25519 supports deterministic messages up to 544 bytes and randomized
long-message signing with P1=FF. X25519 supports agreement with the same
wire/native endian conversion as C.

Bytes 12 and 13 of the 16-byte `00 EE` mapping select Ed448 (default
`0xE8`) and X448 (default `0xE9`). Import tag `0x06` holds the 57-byte
Ed448 seed or the 56-byte little-endian X448 scalar. Public tag `0x86`
carries the raw public key. Classic GENERAL AUTHENTICATE signs a bounded
message in tag `0x81` with pure Ed448 and empty context, or performs X448
agreement with a 56-byte peer key in tag `0x85`. Tag `0x82` returns the
114-byte signature or 56-byte shared secret. F9 certificates encode the raw
public key in RFC 8410 SubjectPublicKeyInfo with absent algorithm parameters.

SM2 supports 32-byte digest signing, chained full-message signing of
`SM3(Z || message)`, and GM/T 0003.2 key agreement. A chained first GA selects
message signing: `7C {[80 <own ID>], 82 00, 81 <message>}`. IDs are 1..32
bytes, defaulting to `1234567812345678`; signatures are raw 64-byte r||s.
Non-chained key agreement accepts:

- Initiator step 1: `7C {[80 <own ID>], 82 00}`; returns tag 82 with ephemeral point.
- Initiator step 2: `7C {82 00, 85 <peer template>}` on the same slot; returns tag 82 with shared key.
- Responder: `7C {[80 <own ID>], 82 00, 85 <peer template>}`; returns ephemeral point in 82 and shared key in 85.

The peer template is ordered `86 <04||static>, 87 <04||ephemeral>, [88 <ID>],
[89 <two-byte key length>]`; key length defaults to 16, range 1..128.
The GA dispatcher treats tag 80 as an identity only for SM2 agreement; other
private-key operations reject it. `piv-normal` independently verifies both
agreement roles, custom identity binding and 125..128-byte BER transitions.
Plain ECDH is rejected for SM2. Initiator ephemeral material lives in the shared
workspace, is checked against its public key and current slot key before use,
and is cleared on failure, signing GA, non-GA commands, selection and reset.
While an initiator exchange retains shared scratch, native HID CBOR and
staged requests return channel-busy. Inline PING/WINK preserve that state.
Management challenges live in applet-owned fields, so native execution may
borrow the workspace between their two steps without revoking authorization.
The same borrowing rule applies when the card context belongs to WebUSB.

A truncated nested agreement TLV returns 6700; complete but invalid peer
templates return 6A80. Both errors return no key bytes.

All three ML-DSA parameter sets persist a 32-byte seed (import tag 09), hash
messages incrementally, and share the public/signature streaming adapter. All
three ML-KEM sets persist 64-byte d||z (import tag 0A), derive their public keys
and decapsulate with implicit rejection into 32-byte shared secrets.

| Algorithm | Default APDU ID | Native ID | Public bytes | Signature / ciphertext bytes |
| --- | --- | --- | ---: | ---: |
| ML-DSA-44 | E2 | 13 | 1312 | 2420 |
| ML-DSA-65 | E3 | 11 | 1952 | 3309 |
| ML-DSA-87 | E4 | 16 | 2592 | 4627 |
| ML-KEM-512 | E5 | 12 | 800 | 768 |
| ML-KEM-768 | E6 | 10 | 1184 | 1088 |
| ML-KEM-1024 | E7 | 17 | 1568 | 1568 |

The 16-byte mapping record holds the enable byte, then the wire IDs of Ed25519,
RSA-3072, RSA-4096, X25519, secp256k1, P-521, SM2, ML-DSA-65, ML-KEM-768,
ML-DSA-44, ML-KEM-512, Ed448, X448, ML-DSA-87 and ML-KEM-1024. The default is
`01 E0 05 16 E1 53 15 54 E3 E6 E2 E5 E8 E9 E4 E7`.
This layout and its PQ defaults intentionally replace the earlier 14-byte
record, whose defaults were ML-DSA-65 = E2, ML-KEM-768 = E3 and ML-DSA-44 = E4.
A stored 14-byte record is not migrated: SELECT returns 6900 because the
record length no longer matches, so devices with old data need an ADMIN
factory reset (50) before PIV can be used again.
All extension IDs must be unique and avoid reserved values, including TDEA03;
validation also applies with extensions disabled. TDEA keys are unsupported.
Neither expanded private keys nor complete long messages are stored.
The native DSA stream shares the 2400-byte CryptoScratch with CTAP. Public
operations retain the complete 1312- or 1952-byte public key there. The
2592-byte ML-DSA-87 key exceeds it and streams in two chunks: rho with
t1[0..3] (1312 bytes), then t1[4..7] (1280 bytes); such a stream cannot be
replayed from the workspace. Signing
uses an overlapping 1888-byte stage. On CIU the stage holds packed key material
from seed expansion through candidate acceptance, then holds signature chunks.
DSA44 coalesces its 32-byte challenge and first 576-byte z polynomial. The
remaining three z polynomials and 84 hint bytes complete the 2420-byte output.
DSA87 emits its 64-byte challenge with the first two 640-byte z polynomials,
then one z polynomial per chunk and the final 83 hint bytes.
Bounded reads drain each chunk before refill.
PQ GENERATE stages only the compact metadata/seed record. The previous slot and
name remain intact until the final public-response chunk has been generated;
that chunk commits the replacement before returning success. Selection, reset,
rejected commands and session cleanup abort an unfinished replacement. Commit
failure returns an error and preserves the previous record. The seed crosses
the classic-to-stream workspace transition in a wiped 64-byte local; no extra
persistent scratch buffer or public-key Flash cache is allocated.
Short command chaining and GET RESPONSE are supported; extended APDUs are
rejected, matching C. Only GA, PUT and IMPORT accept command chaining.

Attestation generates DER X.509 with the F9 certificate's subject as issuer and
its validity period, random serial, CanoKey subject, device serial and policy
extensions. Serial numbers use minimal positive DER INTEGER encoding, including
leading-zero removal and sign padding; the unit suite covers these boundaries.
It covers RSA, all supported EC/Ed/X curves, both ML-DSA sets and both ML-KEM
sets. KEM subject attestation uses the same command; F9 remains
a P-256 issuer. The response is an 18-segment plan with at most
256 encoded bytes; issuer/validity are read from storage, and the PQ public
key is regenerated for the hashing and response passes, restarting its stream
after issuer signing can overwrite PKE.

## Storage and lifecycle design

ADMIN, OpenPGP and PIV use the [shared PIN mechanism](../architecture/pin-mechanism.md).
Applet adapters retain retry-charging and authorization semantics. PIV's
21-byte PIN/PUK record contains a version, two retry counters, two retry limits,
and two eight-byte credentials. Authorization is never persisted.
Failed credential writes invalidate the cache and revoke both grants; reset
alone cannot make an uncertain cache authoritative.
Verification persistently decrements the selected PIN/PUK counter before
comparison so that cutting power cannot bypass the charge. A match restores
the retry limit before granting authorization. The prepaid decrement costs
one extra Flash write on success. Verification patches only that retry byte. Full credential
changes still publish both credentials and their metadata atomically.
Algorithm mapping updates validate the input and atomically patch the fixed
16-byte record before updating the session cache. Repeated identical mappings
still write: this infrequent command omits readback/deduplication to reduce ROM.

PIV records use hexadecimal filenames `0e`..`4c`, with no directory prefix.
Keys store a version-2 discriminator byte, private material, the name bytes,
then six fixed bytes: footer version 3, algorithm, origin, PIN policy, touch
policy and name length. Unnamed ECC and 32-byte seed records therefore fit the
64-byte LittleFS inline limit. A name change resizes the record, so it
republishes the existing key with the new footer through staging; interruption
keeps the old key and name. RSA material is exponent4 plus five active-width
components (644/964/1284 bytes); ECC and PQ records store only their scalar or
seed. Version-1 records and version-2 footers with a fixed 78-byte name field
are rejected. Provision fresh storage.
Key staging batches borrowed pieces in one synchronous open/write/close;
PQ generation still publishes only after the final public response chunk.
Object capacities match C: certificates 6568 bytes, other large objects 3040,
admin data 128. Empty `53 00` certificate writes delete the object. PUT and key
replacement use staging plus atomic rename; interrupted writes keep the previous
committed record. Provisioning uses a completion marker and can resume an
interrupted explicit reset. Initial provisioning preserves the initialized
PIN/PUK record; a missing marker with established key/object storage fails closed.
F9 is excluded from reset deletion. In combined profiles, ADMIN factory recovery
(`50 00 00`, body `RESET`, blocked ADMIN PIN and five confirmation gestures)
also resets PIV. ADMIN PIN is restored last so an interrupted recovery remains
locked and retryable.

`protocol.rs` owns command dispatch and session state. Its child modules handle
management authentication, keys, metadata, staged objects, provisioning and
streaming. All private-operation paths use one PIN-consumption rule. Classic operations
check PIN authorization before requesting a touch. Streaming operations reject
unauthorized requests before initializing private crypto, validate the complete
GA input before requesting touch, and consume a PIN_ALWAYS grant only after a
successful gesture (or a policy allowing no gesture). Malformed input and a
cancelled gesture do not consume that one-use grant. Streaming initialization
and incremental hashing/ciphertext processing may precede touch; no final
signature or shared secret is returned until the gesture succeeds. Parser and
stream phases have named variants; persistent metadata uses named, stable byte
offsets. Crypto operations have explicit ABI discriminants in Rust and matching
C constants in `crates/crypto-backend/include/crypto_ops.h`.

A single registry-owned `SessionWorkspace` has mutually exclusive classic,
streaming-crypto and attestation views; OpenPGP uses the classic view. No applet
has a second worst-case crypto buffer. Native stream resources are aborted before
switching views; GET RESPONSE must not cancel its own live source. Cleanup runs
on response completion, abandonment, parser errors, session reset and transport
preemption. Explicit non-inlining keeps attestation and classic dispatch frames
out of PQ call paths. Scalar-backed plan storage allows in-place initialization
on Thumb-1 without multi-kilobyte aggregate copies.

Intentional improvements over C are atomic object replacement and deriving the
PIN-default metadata flag from the actual credential (including PUK reset).
Malformed duplicate GA tags and invalid DER are rejected; exact error precedence
for every malformed legacy input is not an interoperability guarantee. Rust
storage is not a migration/import of legacy C credential files.

## Validation

From the parent CIU repository:

```sh
cmake -S canokey-core -B build/rust-piv-host -DCANOKEY_PROFILE=piv
cmake --build build/rust-piv-host
ctest --test-dir build/rust-piv-host --output-on-failure

cmake -S canokey-core -B build/rust-combined-host \
  -DCANOKEY_PROFILE=full
cmake --build build/rust-combined-host
ctest --test-dir build/rust-combined-host --output-on-failure

python3 tests/host/run_fixtures.py --fixture storage

cmake --preset devkit
cmake --build --preset build-devkit
```

The Python PIV suite uses `cryptography >= 50` for independent ML-DSA/ML-KEM
verification and pinned `kyber-py==1.2.0` for ML-KEM-512, which cryptography
does not expose. Install `tests/integration/requirements.txt`. It tests classical/PQ key generation and imports, signatures,
ECDH and SM2 agreement, implicit rejection, X.509 attestation, management auth,
objects, policies, retry/reset, all retired slots, interrupted input and
abandoned output. SM2 arithmetic is independently checked by `tests/piv_sm2.py`.
The native storage contract test compiles the production LittleFS backend with
a RAM block device, including path IDs, staged replacement, move/delete, remount
and failure invalidation. Host builds link the production `key_crypto.c` and `piv_crypto.c` adapters against
the host primitive backend; there is no second test implementation of those
adapters. Python independently verifies their outputs. `combined-reset` seeds
all applets, checks authorized/unauthorized ADMIN PIV reset, then verifies that
factory recovery clears every applet.

The Python suites share `card_test.py` for transport and APDU handling. PIV
scenarios are ordinary functions, reused by host and HIL. Reports count completed
logical command checks (including automatic chaining/GET RESPONSE), not independent
scenarios. On failure they retain completed steps, the failing APDU identifiers,
its duration, the active scenario and error. Rust tests cover retry durability, PIN error paths and transport cleanup.

DevKit builds require the 48-vector/early-ResumeLoader boot gate. Host tests,
linking, and offline stack inspection alone do not establish measured device stack
high-water, power-loss recovery, or third-party PIV client interoperability;
these require dedicated-device HIL validation.

### CIU DevKit measurements, 2026-09-23

The smoke suite ran 280 checks. The 41 reset and power-off/on checks covered
keys, a 6504-byte object, names, changed PIN and management key, retry counts
and authorization revocation. These runs exercised completed writes. Physical
touch, third-party clients and interruption during writes require separate runs.

The PIV-only HIL run exposed missing CCID time extensions. PIV and OpenPGP
share the timer, and a 31-second generation exercised the corrected path.
Separating buffered-command temporaries from private dispatch reduced the
observed RSA-2048 stack peak from 5300 to 4956 bytes.

The follow-up measured P-521 generation and attestation at 5024 and 6296 bytes
of stack high-water, and ML-DSA-65 at 3688 and 4672 bytes. The instrumentation
isolated individual APDUs because the UART algorithm tag reports the last
classic primitive. These results belong to the historical 7680-byte stack
reservation and 5120-byte ordinary target.
