<!-- SPDX-License-Identifier: Apache-2.0 -->
# PIV

The `piv` feature enables command parsing, authorization, object and key
storage, policy and certificate encoding in `crates/core/src/applets/piv/`.
The native adapters in `crates/crypto-backend/c/` provide cryptographic primitives.

## Command coverage

| Command | Shape / authorization / effects |
|---|---|
| SELECT | Full 11-byte AID, nine-byte right-truncated AID, or legacy five-byte RID; other prefix lengths are rejected; repeated selection preserves PIN and management authorization and abandons transient streams and challenges. |
| VERIFY / logout | `20 00 80` with eight bytes verifies PIN; empty queries status. `20 FF 80` revokes PIN authorization. |
| CHANGE REFERENCE DATA | `24 00 80/81`, old and new eight-byte PIN/PUK. Changing the PIN grants session access. Changing the PUK preserves PIN status. |
| RESET RETRY COUNTER | `2C 00 80`, eight-byte PUK and new PIN; success restores both counters and preserves PIN status. A PUK mismatch revokes PIN access and charges only the PUK. |
| GET CHALLENGE / version / serial | `84`, `FD`, `F8`, zero P1/P2. Versions come from the same CMake release fields as C. |
| GET / PUT DATA | `CB/DB 3F FF`, `5C <tag>`; PUT requires management authorization. PIN protects biometric and printed objects. |
| GENERAL AUTHENTICATE | `87 <algorithm> <slot>`, `7C` template; ordinary slots only, key-specific PIN and touch policies. AES-192 external and mutual management authentication use slot 9B, P1=00/0A. |
| GENERATE | `47 00 <slot>`, `AC {80 <algorithm>, [AA <PIN policy>], [AB <touch policy>]}`; management authorization. |
| IMPORT | `FE <algorithm> <slot>`, incremental native PIV component TLVs and optional AA/AB policies; management authorization. |
| Management-key rotation | `FF FF FF/FE`, `0A 9B 18 <24 bytes>`; management authorization, FE enables mandatory touch. |
| Metadata / directory | `F7 00 <reference>` or `F7 01 00`; public keys, policies, origin, default-credential and retry information. |
| Container name | `F5 00/01 <slot>` reads/writes up to 78 bytes of valid UTF-16LE; writes require management authorization and nonempty names must be unique. |
| Move / delete | `F6 <destination/FF> <source>`; management authorization, ordinary slots only, certificates stay in place. |
| Retry limits | `FA <PIN limit> <PUK limit>`, empty body; both management and PIN authorization, PIN limit 1–10 and PUK limit 1–15, resets credentials and revokes grants. |
| PIV reset | `FB 00 00`, empty body, both PIN and PUK blocked. Restores PIV defaults and preserves F9. |
| ADMIN PIV reset | In ADMIN, `04 00 00`, empty body, verified ADMIN PIN. Same effect as PIV `FB`. |
| Algorithm mapping | `EE 01/02 00` reads/writes the 16-byte configuration; writes require management authorization. |
| Attestation | `F9 <slot> 00`, empty body; generated keys only, no authentication, P-384 F9 signer and provisioned F9 certificate required. |

Ordinary asymmetric slots are 9A/9C/9D/9E and 82..95. F9 accepts only P-384 and
signs only certificates built by ATTEST. Earlier firmware allowed hosts to
sign arbitrary digests with F9, which could be used to forge attestations.
Well-formed GENERAL AUTHENTICATE requests targeting F9 now return `6A86`
regardless of key presence, PIN authorization or touch policy.

PIN policies are never/once/always (1/2/3); the slot defaults are always for
9C, never for 9E/F9 and once elsewhere, and the default touch policy is never
for every slot. GENERATE and IMPORT reset both policies to the destination
slot's defaults before applying AA and AB, so an omitted AA or AB policy (or
an explicit DEFAULT value 0) selects the slot default rather than retaining
the policy of a previously installed key. Touch policies are never/always/
cached (1/2/3). USB caches a physical touch for 15 seconds under the cached
policy. A request owns its gesture so PASS cannot reuse a touch consumed by PIV.
On all NFC products, including Air, both always and cached require a live
request within the [15-second power-on window](../platform/nfc.md#openpgp-and-piv-tap-window).
The same deadline applies to each phase of touch-protected management
authentication. The never policy has no tap deadline.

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
and raw private operations. Private operations require an exact-width modulus
and a representative below that modulus. P-256, secp256k1, P-384 and P-521
support generation, scalar import, DER ECDSA signatures and ECDH. ECDSA digest
integers up to 65 bytes are left-padded to curve width. Following FIPS 186-5,
a 66-byte P-521 value is converted to its leftmost 521 bits.

Classic GENERAL AUTHENTICATE signs 1–544 message bytes in tag `0x81` with
deterministic Ed25519 or Ed448. With extensions enabled, P1=`0xFF` streams
tag `0x81` using a fresh randomized nonce and selects the curve from the slot.
Both modes return a pure RFC 8032 signature in tag `0x82` (64 bytes for
Ed25519, 114 for Ed448). Ed448 uses the empty context.

The default `00 EE` mapping assigns Ed448 `0xE8` and X448 `0xE9`. Import
tag `0x06` carries the 57-byte Ed448 seed or 56-byte little-endian X448 scalar.
For X25519 it carries the 32-byte RFC 7748 little-endian scalar, which is
reversed into native big-endian storage; OpenPGP instead imports a big-endian
integer. X25519 and X448 take raw peer keys in tag `0x85` and return shared secrets
of 32 and 56 bytes respectively in tag `0x82`. Public tag `0x86` carries
the raw public key. F9 certificates use RFC 8410 SubjectPublicKeyInfo with
absent algorithm parameters.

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
A repeated initiator start returns `0x6985` after the PIN check and before
loading private material, requesting touch or consuming a one-use PIN grant.
The 228-byte exchange packet has its own wipe on scope exit. Both roles erase
it even if public-key derivation, point comparison or the static-key reload
fails before the native exchange.
While an initiator exchange retains shared scratch, native HID CBOR and
staged requests return channel-busy. Inline PING/WINK preserve that state.
Management challenges live in applet-owned fields, so native execution may
borrow the workspace between their two steps without revoking authorization.
The same borrowing rule applies when the card context belongs to WebUSB.

A truncated nested agreement TLV returns 6700; complete but invalid peer
templates return 6A80. Both errors return no key bytes.

All three ML-DSA parameter sets persist a 32-byte seed (import tag `0x09`), hash
messages incrementally, and share the public/signature streaming adapter. All
three ML-KEM sets persist 64-byte d||z (import tag `0x0A`), derive their public keys
and decapsulate with implicit rejection into 32-byte shared secrets.

PQC public keys use tag `0x87` for ML-DSA and `0x88` for ML-KEM, both in
GENERATE's `0x7F49` template and inside GET METADATA's `0x04` field.
These encodings carry raw public-key bytes.

GENERAL AUTHENTICATE accepts the following values in the `0x7C` template.
Each request starts with an empty `0x82` field. The response carries the
signature or shared secret in `0x82`.

| Operation | Request fields following the empty `0x82` |
| --- | --- |
| ML-DSA pure signing | `0x81` message, with empty context |
| ML-DSA signing with context | `0x87` context of up to 255 bytes, then `0x81` message |
| ML-DSA external μ signing | `0x88` containing the 64-byte FIPS 204 message representative |
| ML-KEM decapsulation | `0x86` ciphertext of the selected parameter set's exact size |

ML-KEM requests using the former `0x81` ciphertext tag return `0x6A80`.
Both ML-DSA message modes absorb the context and message incrementally.
External μ reuses the hash storage in the native signing workspace and uses
the same hedged signer and streamed output. The PQC encodings match
[YubiKit 6.0 Beta](https://github.com/Yubico/yubikey-manager/blob/6.0.0-beta.0/crates/yubikit/src/piv.rs).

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
Custom mappings survive applet selection and power cycles. After a PIV or
device reset, clients that need custom IDs must reapply them with `EE 02`.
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
Clients use short APDUs from session start and GET RESPONSE for long replies.
GA, PUT and IMPORT accept command chaining. Extended APDUs return `0x6700`.

Attestation generates DER X.509 with the F9 certificate's subject as issuer and
its validity period, random serial, CanoKey subject, device serial and policy
extensions. Serial numbers use minimal positive DER INTEGER encoding, including
leading-zero removal and sign padding; the unit suite covers these boundaries.
It covers RSA, all supported EC/Ed/X curves and all ML-DSA and ML-KEM
sets. KEM subject attestation uses the same command; F9 remains
a P-384 issuer. Both X.509 signature algorithm fields identify ECDSA with
SHA-384. The response is an 18-segment plan with at most
288 encoded bytes; issuer/validity are read from storage, and the PQ public
key is regenerated for the hashing and response passes, restarting its stream
after issuer signing can overwrite PKE.

## PIN and PUK

[SP 800-73pt2-5](https://doi.org/10.6028/NIST.SP.800-73pt2-5) §§2.4.3 and
3.2.1–3.2.3 define the eight-byte fields and security status transitions.
A PIN contains 6–8 ASCII digits padded on the right with `0xFF`. VERIFY checks
the supplied PIN, CHANGE PIN checks both fields and RESET RETRY COUNTER checks
only the replacement PIN. A PUK accepts any eight binary bytes.

Blocking takes precedence over format checks. A malformed PIN in a correctly
sized command returns `0x6A80` without comparison, writes or grant changes.
Mismatches follow the [shared retry rules](../architecture/pin-mechanism.md#durable-retry-order).
An empty VERIFY reports `0x63C0` for a blocked PIN. After either successful
PIN replacement, PIN Always requires a fresh explicit VERIFY.

The PIN retry ceiling follows [SP 800-73pt1-5](https://doi.org/10.6028/NIST.SP.800-73pt1-5)
Table 4. CanoKey retains its NFC extension. The Discovery Object advertises
no VCI (`0x40`). Part 2 Table 2 requires VCI for contactless PIN verification
and change, and excludes ordinary contactless PUK changes and PIN resets.

## Storage and lifecycle design

The 21-byte PIN/PUK record stores a version, two retry counters, two limits
and both eight-byte credentials. Installation rejects malformed PINs and
limits outside the supported ranges. Only retry metadata, factory-default
flags and session authorization remain in memory between commands. A read
or commit failure invalidates the metadata and revokes PIN access until reload.

Algorithm mapping updates validate the input and atomically patch the fixed
16-byte record before updating the session cache. Repeated identical mappings
still write: this infrequent command omits readback/deduplication to reduce ROM.

PIV records use hexadecimal filenames `0e`..`4c`, with no directory prefix.
A missing key record means the slot has no key. A zero-length record fails
metadata validation with `6900`. Authorized deletion (`F6 FF`) can still
remove a malformed ordinary key record.

Keys store a version-2 discriminator byte, private material, the name bytes,
then six fixed bytes: footer version 3, algorithm, origin, PIN policy, touch
policy and name length. Unnamed ECC and 32-byte seed records therefore fit the
64-byte LittleFS inline limit. A name change resizes the record, so it
republishes the existing key with the new footer through staging; interruption
keeps the old key and name. RSA material is exponent4 plus five active-width
components (644/964/1284 bytes); ECC and PQ records store only their scalar or
seed.
Key staging batches borrowed pieces in one synchronous open/write/close;
PQ generation still publishes only after the final public response chunk.
Object limits are 6568 bytes per certificate, 3040 per other large object
and 128 for admin data. Empty `53 00` certificate writes delete the object.
PUT and key replacement use staging and atomic rename. Interrupted writes
keep the previous committed record.

First installation and PIV reset (`FB` or ADMIN `04`) share a pending marker.
Startup resumes a pending operation or initializes empty PIV storage. Missing
or invalid records on a completed installation stop startup without restoring
credentials. If a storage error interrupts `FB`, reselect PIV to reload the
records and complete any pending reset before sending more commands.

PIV reset restores the default PIN, PUK, retry limits, management key and
algorithm mapping. It removes ordinary keys and objects, regenerates CCC and
CHUID, and preserves F9. [ADMIN factory reset](admin-pass.md#command-admission)
also clears the F9 label and policy overrides while retaining the issuer key
and certificate.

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

The PIN-default flag reflects the stored credential, including after a PUK
reset. The parser rejects duplicate GA tags and invalid DER.

## Validation

From the Core checkout:

```sh
cmake -S . -B build/piv -DCANOKEY_PROFILE=piv -DENABLE_TESTS=ON
cmake --build build/piv
ctest --test-dir build/piv --output-on-failure
```

The Python PIV suite uses `cryptography >= 50` for independent ML-DSA/ML-KEM
verification and pinned `kyber-py==1.2.0` for ML-KEM-512, which cryptography
does not expose. Install `tests/integration/requirements.txt`. It tests classical/PQ key generation and imports, signatures,
ECDH and SM2 agreement, implicit rejection, X.509 attestation, management auth,
objects, policies, retry/reset, all retired slots, interrupted input and
abandoned output. The suite uses `tests/integration/piv_sm2.py` as an independent
SM2 reference. Host builds link the production `key_crypto.c` and `piv_crypto.c`
adapters against the host primitive backend. Python verifies their outputs
independently. `combined-reset` seeds all applets, checks authorized and
unauthorized ADMIN PIV reset, then verifies that factory recovery clears every
applet.

The Python suites share `card_test.py` for transport and APDU handling. PIV
scenarios are ordinary functions, reused by host and HIL. Reports count completed
logical command checks (including automatic chaining/GET RESPONSE), not independent
scenarios. On failure they retain completed steps, the failing APDU identifiers,
its duration, the active scenario and error. Rust tests cover retry durability, PIN error paths and transport cleanup.

Use the [host test guide](../testing/README.md) for full-profile and native
storage tests. The CIU port documents firmware builds and maintains physical
stack, power-loss and client interoperability measurements.
