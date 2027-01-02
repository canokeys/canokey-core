# CTAP2

`ctap::Applet` owns shared session/execution/response state. The APDU adapter is
in `apdu.rs`. Native HID and APDU commands use the same container and transient workspace. ADMIN reset
uses `reset_persistent`; ordinary transport/session reset does not erase records.
Provisioning and SM2 settings return typed errors mapped by ADMIN to its existing
status words. Certificate staging owns begin, append, commit and abort together.

## Resident storage groups

Changing from an older record layout requires fresh provisioning.
The 100 logical slots share 25 physical files, `50`..`68`, four consecutive slots
per file. Each starts with `CTG2` followed by four big-endian u16 lengths.
Zero length means absent. Present members follow in slot order. The five
variable fields fit in a 327-byte member. Policy bit `0x08` adds a 32-byte
largeBlobKey after those fields, bringing the maximum member and group sizes to
359 and 1448 bytes. Reads validate the envelope and requested member. Mutations
also validate copied members before publication.

Mutations stream into the session stage using disjoint existing workspace
borrows and a single atomic publish. Last-member deletion removes the file.
No group-sized stack buffer or extra file cache is used. Enumeration and
same-RP/user replacement retain logical-slot order. Reset deletes the groups.
Atomic publication and error handling for deletion and user-information updates
are described under [resident mutations](#resident-mutations-and-rp-enumeration).
The CIU storage model checks complete old/new group bytes after interrupted
writes and measures capacity across credential sizes.

## Commands and capabilities

The `ctap` feature enables the Rust applet. A product selects its transports
through its platform profile.

- CTAPHID supports INIT, PING, WINK, CANCEL and CBOR. INIT advertises WINK,
  CBOR and NMSG (`0x0d`). On an idle channel, MSG and LOCK return
  INVALID_CMD (`0x01`).
- FIDO SELECT (`00 A4 04 00`) returns `FIDO_2_0`. USB CCID and WebUSB use
  AID `F043414E4F464944`, and NFC uses `A0000006472F0001`.
  Legacy U2F APDU instructions return `6D00` after selecting FIDO.
  `80 10 00 00` carries CTAP bytes; ISO chaining uses CLA `90` and final CLA `80`.
  GetInfo is command `04`, with no parameters. Unknown CTAP commands return
  CTAP UNHANDLED_REQUEST (`F1`) inside a successful APDU envelope.
- clientPIN (`06`) protocols 1 and 2: getPinRetries, getKeyAgreement, setPIN,
  changePIN, legacy getPinToken and getPinUvAuthTokenUsingPinWithPermissions.
  GetInfo reports the actual configured-PIN flag and protocols `[1, 2]`.
- GetInfo's product capabilities are declared in `crates/core/codegen/ctap.rs`.
  `transports` (0x09) lists every credential transport. `transportsForReset`
  (0x1A) lists only `["usb"]` on USB and dual-interface products, and only
  `["nfc"]` on NFC-only products. Both fields describe the product regardless
  of which connection carries GetInfo (CTAP 2.3 §6.4).
  Standalone HID enables `ctap-usb` independently of wired ADMIN settings.
  CTAP builds without either transport feature retain the USB default.
  The host-only `canokey-ctap::schema::get_info` compiler owns standard field
  identifiers, map/array counts, PIN protocol order and algorithm envelopes.
  It coalesces fixed bytes into immutable Flash fragments; the shared runtime
  encoder writes them and current state directly into the response workspace.
  `forcePINChange` is present only when true. Product capability declarations
  do not install command implementations or enable algorithms.
  It reports resident credentials, supported credential algorithms, credential
  management, largeBlobs and the implemented extensions. The AAGUID is
  `244eb29e-e090-4e49-81fe-1f20f8d3b8f4`.
- authenticatorSelection (`0x0B`) waits up to 30 seconds for a fresh USB
  press and release. NFC checks that the contactless session is live.
- authenticatorConfig (`0x0D`) supports toggleAlwaysUv (`0x02`) and
  setMinPINLength (`0x03`). USB and dual-interface products also support
  enableLongTouchForReset (`0x04`). Repeating it still requires authorization
  when configured and leaves the stored policy untouched. NFC-only products
  omit `longTouchForReset` (0x18) and exclude `0x04` from
  `authenticatorConfigCommands` (0x1F). They reject
  that subcommand with `CTAP1_ERR_INVALID_PARAMETER` (CTAP 2.3 §6.11).
- authenticatorReset (`0x07`) must arrive over the advertised reset transport
  within ten seconds of power-on (CTAP 2.3 §6.6). Dual-interface products
  return `CTAP2_ERR_OPERATION_DENIED` (`0x27`) over NFC regardless of policy.
  NFC-only products use the live contactless presentation. USB requires a
  fresh press and release within the 30-second user action timeout. When
  `longTouchForReset` is true, a single press must last at least five seconds
  (CTAP 2.3 §7.7.3). The release may occur after the admission window closes.
  Success deletes PIN/policy, master, counter, resident credentials and
  largeBlob records, restoring the default disabled long-touch policy on USB.
  The admission check uses saturating uptime. Neither a transport reset nor
  rollover of the interval clock reopens the window. A failed deletion revokes
  cached authorization but does not restore retry counters.
- makeCredential/getAssertion/getNextAssertion support ES256 (-7) and ESP256
  (-9) for P-256, ES384 (-35) and ESP384 (-51) for P-384, and EdDSA (-8) and
  Ed25519 (-19) for Ed25519. Ed448 (-53), ML-DSA-65, ML-DSA-44, ML-DSA-87
  and SM2 are also available. GetInfo advertises both identifiers for each
  supported pair. Registration selects the first supported entry in the
  client's list and uses its identifier in the credential public key.
  Registration requires provisioned P-384 packed attestation.
  Discoverable credentials, exclusion, credProtect, minPinLength (RP allowlist),
  credBlob (32 bytes), largeBlobKey, hmac-secret/hmac-secret-mc (protocols 1/2),
  and thirdPartyPayment are implemented.
- Credential management (`0a`, preview `41`) supports metadata, RP/credential
  enumeration, deletion and user-information updates with CM token permission.
- largeBlobs (`0c`) supports a 4096-byte serialized array and 1232-byte fragments.

Admin configures SM2 COSE identifiers. SM2 settings reserve standard COSE
identifiers supported by the applet, including -9, -51 and -19.
Idle or late CANCEL is silent. During fragmented RX, same-channel CANCEL
is an unexpected initial report and returns a HID sequence error. A foreign
CANCEL returns busy without altering RX. During execution a matching,
zero-length CANCEL observed at a [progress check](#ownership-and-streaming)
returns CTAP `0x2d`.

## Credentials and large blobs

Record `4e` holds a 32-byte random master; `4f` holds the four-byte big-endian
signature counter. A 34-byte credential ID contains the credential scheme,
policy flags, a 16-byte nonce and a 16-byte authentication tag. The scheme
distinguishes both COSE identifiers in each pair, including when credential
management exports the public key. Nonresident credentials use no per-credential
Flash. The counter commits before signing. If SHA-256 fails on the P-256
assertion transcript, GetAssertion and GetNextAssertion return `0x7f` without
signing or rolling back the counter.

The internal KDF follows NIST SP 800-108r1-upd1 §4.1 in Counter Mode. The
HMAC input is `BE32(1) || Label || 0x00 || Context || BE32(L)`, where
`L` is the output length in bits. Each derivation takes the leftmost `L`
bits of one HMAC block. The block number is encoded in the input and
has no persistent state.

| Label | Output | PRF and context |
|---|---|---|
| `0x00` | 32-byte handle MAC key | HMAC-SHA-256 with empty context |
| `0x01` | Signing seed or scalar candidate | HMAC-SHA-256 for 32 bytes and HMAC-SHA-512 for 48 or 57 bytes. Context is the ID prefix through the nonce, RP hash and eight SM2 setting bytes for SM2 only |
| `0x03` | 32-byte CredRandomWithoutUV | HMAC-SHA-256 over the full ID and RP hash context |
| `0x04` | 32-byte CredRandomWithUV | HMAC-SHA-256 over the full ID and RP hash context |

The handle tag is the first 16 bytes of HMAC-SHA-256 under the dedicated
handle MAC key over the signing context. The two CredRandom values key
the protocol HMAC of client salts. When requested at registration,
largeBlobKey is generated from the RNG and published with the resident
member. GetAssertion and GetNextAssertion return it when the initial
GetAssertion requests the extension. Credential management reads the same value.
User-information updates preserve it.

For allowList and excludeList selection, every handle must authenticate its tag.
P-256, P-384 and SM2 also require a valid private scalar. Ed25519, Ed448 and
ML-DSA accept every seed of their respective widths, so selection can defer
seed derivation until signing.

Ed448 uses COSE algorithm -53 and an OKP key with curve 7 and a 57-byte
public value. Handle scheme `0x06` derives a 57-byte signing seed with
the Counter Mode KDF and HMAC-SHA-512. Assertions sign
`authenticatorData || clientDataHash` and return 114 raw signature bytes.

Records `0x50` through `0x68` hold 100 discoverable credentials in groups of
four. Each occupied slot contains the credential ID, RP hash, RP display
prefix, user ID, name, display name and credBlob. Re-registering the same
RP/user atomically replaces its entry and invalidates the old resident ID.
During discovery, getAssertion validates each group header once while counting
matches in descending slot order. getNextAssertion reads fresh metadata below
the previous slot, including slot zero. An intervening command or more than
30 seconds of inactivity ends the sequence. The [PIN token deadline](#pin-state)
also applies when getAssertion used a token.
GetInfo obtains the group sizes and validates occupied groups in the idle
key workspace before encoding the remaining discoverable capacity.

For makeCredential, a credBlob longer than 32 bytes is consumed within the
normal request-size limit and reported as `credBlob: false`; the credential
still succeeds, and no truncated blob is persisted. getAssertion then returns
an empty blob. Nonresident credentials also report `false`. RP enumeration
selects one representative slot per complete RP hash and reads its display ID
and hash from the same record.

Record `b4` holds the committed serialized large-blob array. Each set fragment is
materialized in the shared command workspace, releasing input PKE before crypto.
When a PIN is set or alwaysUV is enabled, each fragment requires LBW permission
and authenticates `FF*32 || 0c00 || LE32(offset) || SHA256(fragment)`.
An offset mismatch during a live upload returns `INVALID_SEQ` and preserves the
accepted prefix for retry. A retry that exceeds the declared length returns
`INVALID_PARAMETER` and aborts staging. Token expiry aborts an authenticated
upload before the next offset check. Core accumulates
SHA-256 in RAM and checks the checksum before atomic publication. Reads stream
directly from the committed file into response fragments.

## ES384 credentials

ES384 uses COSE algorithm `-35`, EC2 curve `2` and 48-byte affine
coordinates. Assertions use DER ECDSA signatures
over SHA-384 of `authData || clientDataHash`.

The credential ID keeps its 34-byte layout with a dedicated scheme byte.
The Counter Mode KDF uses HMAC-SHA-512 for the 48-byte scalar candidate.
Credential creation retries with a new nonce if the scalar is outside the
secp384r1 group.

## SM2 credential profile

SM2 uses private COSE values `-65537` for both algorithm and curve by default.
[ADMIN configuration](product-protocol.md#ctap-sm2-configuration-and-credential-enumeration)
sets the identifiers for registration, assertions and credential management.
SM2 stores the same compact
34-byte credential ID as the other algorithms. Private-scalar derivation rejects
zero and scalars at or above n-1 (SM2 signing needs the inverse of 1+d), retrying
with a fresh nonce without modular reduction.

SM2 signs `SM3(ZA || authData || clientDataHash)` with the standard identity
`1234567812345678`. Signatures are the 64 raw big-endian bytes r||s, matching C;
ES256 and ES384 signatures use DER. A small key-service digest operation computes ZA
and SM3 using existing primitives. It keeps the SM3 context in a separate frame
from ordinary ECC signing. The host test uses the independent Python SM2 group
and SM3 implementation for assertion verification, including
resident enumeration, RP/algorithm-tamper rejection and restart persistence.

## Secret extensions and credential responses

hmac-secret and hmac-secret-mc reuse clientPIN's P-256 decapsulation and protocol
1/2 key derivation. The streaming schema owns only the peer point, encrypted
salts and authentication tag; no request/PKE bytes remain live during crypto.
The MC variant requires `hmac-secret: true`; absent or false returns
MISSING_PARAMETER (14). Unsupported unsigned enterpriseAttestation values return
INVALID_PARAMETER (02), while other CBOR types return UNEXPECTED_TYPE (11).
Invalid salt authentication never decrypts the salt.

GetAssertion checks `hmac-secret` after PIN/UV processing and credential lookup
(CTAP 2.3 §§6.2.2, 12.7). At that point, explicit `up: false` returns
`CTAP2_ERR_UNSUPPORTED_OPTION` (0x2B) before key agreement, even with a valid
PIN/UV token. Omitting `up` defaults to `true`. Rejection ends any pending
assertion sequence, so getNextAssertion returns `CTAP2_ERR_NOT_ALLOWED` (0x30).

The UV result selects the CredRandom label. After a successful assertion,
getNextAssertion reuses the UP and UV flags and prepared salts. The shared
output engine prepares the IV, writes each HMAC-SHA-256 result directly into the ciphertext
body and encrypts that body in place with AES-256-CBC. Protocol 1 uses the zero IV;
protocol 2 obtains a fresh IV before salt HMAC. Invalid salt/output lengths
invoke no primitives. The caller wipes CredRandom on every exit and
all output on failure; native HMAC scratch cleanup remains in the crypto adapter.
The shared tests cover both protocols, one/two salts, every output capacity and
partial RNG/HMAC/CBC failures; product vectors independently verify ciphertext.
Only the prepared salts and AES key survive getNextAssertion. They are wiped at
enumeration completion, error, reset or any unrelated command. No extension
secret is cached in Flash. thirdPartyPayment uses one authenticated credential
flag, including nonresident credentials, and is reported by assertions on request
and by credential management.

After signing, credential responses stream three segments: CBOR prefix, signed
authData, and CBOR suffix. Prefix/suffix share the existing 528-byte output area;
authData remains in the existing input area. This supports full user metadata
and simultaneous extensions without increasing either buffer. The key workspace
is still wiped immediately; retained response bytes are public protocol output.

## PIN state

ClientPIN admits durable exhaustion and the power-cycle attempt limit before
agreement/MAC work. The shared `client_pin::retry::verify` persists a decrement
before decrypting/comparing the current PIN. A correct verifier restores the
volatile allowance and persists the full retry refund before new-PIN policy,
replacement or token publication. Thus a rejected new PIN still refunds a
correct old PIN. An uncertain charge/refund stops all later work; it never
authorizes a compensating write. Product adapters retain record ownership,
atomic storage operations and temporary-secret erasure.

Record `4d` atomically contains the PIN and policy in 20 + 32*N bytes:

- Bytes 0..15: SHA-256 PIN prefix; byte 16: retries; byte 17: Unicode code-point count (zero means no PIN).
- Byte 18: minimum PIN length; byte 19: alwaysUV / forceChange / longReset in bits 0..2, RP count N in bits 3..5.
- N RP ID SHA-256 hashes (N = 0..4), for the minPinLength extension allowlist.

Missing means unconfigured with eight retries and minimum four; malformed or
unreadable records fail closed. PINs contain up to 63 code points and
63 UTF-8 bytes, without embedded NUL. Minimum length can only increase.

A bare `0d` command (no CBOR body) returns legacy status `F1`; a truncated
CBOR body returns `12`, while an empty map returns missing-parameter `14`.
These rejected requests do not mutate authenticator policy.

Config authentication covers `FF*32 || 0d || subcommand || subCommandParams`,
including the exact optional parameter-map encoding and unknown parameters.
When PIN or alwaysUV is set it requires a valid protocol 1/2 token with ACFG
permission (0x20), except when disabling alwaysUV without a PIN. Config
does not impose an RP constraint.
Setting forceChange without a PIN fails. Raising the minimum above the current
PIN length sets forceChange and revokes the token. Both token-issuance commands
are blocked until a valid changePIN atomically updates the PIN and clears the
flag (legacy returns PIN_INVALID; scoped issuance returns PIN_POLICY_VIOLATION).
While forceChange is set, changePIN rejects a new PIN whose stored SHA-256 prefix
matches the current PIN with PIN_POLICY_VIOLATION without consuming a retry
(CTAP 2.3 §6.5.5.6); an unforced changePIN may reuse the current PIN.
The RP list replaces the previous list, including an empty list to clear it.
Only hashes are persisted; raw RP strings are not needed for extension matching.

ECDH uses the existing validated P-256 primitive. Protocol 1 derives SHA-256(Z);
protocol 2 uses the CTAP HKDF labels and separate HMAC/AES keys. Rust owns the
protocol schedule, with existing C hash/HMAC/AES/key primitives unchanged.
Encrypted fields, shared secrets, hashes and key workspace are wiped on exit.
PIN changes use atomic replacement. Wrong PIN attempts are charged durably before
comparison. Three consecutive failures require reboot; eight exhaust durable
retries. A transport/session reset clears key agreement and tokens but cannot
restore either retry counter. Valid PIN verification restores durable retries.
Invalid changePIN authentication never consumes a retry.

A compared mismatch calls `canokey_ctap::session::lose_pin_agreement`: the
private agreement is wiped, while the existing standard token, RP binding and
issuance/use clocks survive. After three mismatches, token authorization is
blocked too. A fresh getKeyAgreement or session reset does not restore the
power-cycle allowance. An early blocked ClientPIN request does not invalidate
an agreement obtained while blocked. Only getKeyAgreement generates a key.
Decapsulation without a live key returns `PIN_AUTH_INVALID` before reading the
encrypted PIN or charging a retry, because the host secret cannot match any
replacement. Generation or primitive uncertainty revokes the complete session.

Standard command error teardown consumes `canokey_ctap::session::reset_on_error`.
Internal (`0x7f`) revokes the complete authorization session because a primitive
or persistent commit may have left uncertain state. Ordinary request, token
MAC/scope and presence rejections retain agreement and any token not already
expired or consumed. Error cursor/output cleanup is separate and mandatory;
transport generation invalidation still revokes authorization. Product-only
storage/integrity errors must map to Internal or revoke in their adapter.

HID CIDs share one CTAP session. Other card commands, including SELECT,
preserve its PIN token, key agreement, assertion window and management cursor.
An unfinished largeBlob upload holds the shared storage stage and digest, so
the first APDU after HID aborts it. The host must restart from offset zero.

HID and APDU clients never share a session. The first CTAP command on the
other link revokes the previous session before it executes. Leaving the FIDO
card applet ends an APDU session. A HID `SET_INTERFACE` or a Core reset,
including CCID slot power, ends either one.
The [transition table](../architecture/execution.md#authorization-and-resource-lifetime)
covers rejected handoffs, control traffic and pending responses.

Core keeps token permissions and RP binding in RAM. The issuing transport fixes
the initial and rolling use limits at 19.8 seconds for NFC and 30 seconds for USB
([CTAP 2.3 §6.5.2.1](https://fidoalliance.org/specs/fido-v2.3-ps-20260226/fido-client-to-authenticator-protocol-v2.3-ps-20260226.html#authnrClientPin-globalState-puat)).
Each command checks `Token::remaining_ms` using wrapping tick differences.
The token expires at the idle deadline or 600 seconds from issuance, whichever
comes first. Authorization requires a nonzero permission mask with every
requested bit, checks RP scope and verifies the MAC once. The first
`makeCredential` or `getAssertion` request that passes these checks binds a
token issued by legacy `getPinToken` to the request's RP. This happens before
the credential operation completes. Subsequent requests for another RP return
`PIN_AUTH_INVALID`. Only successful token authorization refreshes the idle timer.
Primitive MAC errors retain their native status.

At command admission, Core discards any RP or credential enumeration,
assertion sequence or largeBlob upload authenticated by an expired token
([CTAP 2.3 §6](https://fidoalliance.org/specs/fido-v2.3-ps-20260226/fido-client-to-authenticator-protocol-v2.3-ps-20260226.html#stateful-commands)).
Sequences started without a token keep their own limits.
`getAssertion` with `up: false` preserves permissions. User presence consumes
all permissions except large-blob write. When none remain, Core erases the
token secret and RP binding but retains the clocks for the assertion sequence.
The assertion inactivity clock starts when the signed response is ready.
GetNextAssertion refreshes only that clock. Credential authorization is
checked at admission before the presence wait. The wait does not renew the
token or grant permission for a subsequent command.

## Ownership and streaming

`protocol::ctaphid` decodes/encodes only the 64-byte wire layout.
`runtime::ctaphid::Transport` owns CID, sequencing, message length, receive
deadline and response position. `crates/ffi/src/transport/hid/` owns endpoint reports and the ISR/main-loop
handoff. USB interrupts never enter the core or use PKE.

The main loop takes the queued report into a 64-byte local before rearming
OUT. A CANCEL can then arrive during execution without changing the borrowed
input. An interrupt during an empty poll leaves the report for the next poll.
Short requests use a 192-byte inline buffer. Larger ones use a single PKE
lease up to the 1296-byte request limit.

Active APDU chains, unread responses and pending CCID or WebUSB replies
block a native workspace loan. During HID execution, presence progress
can service slot status but cannot dispatch a general APDU. See
[USB ownership and resets](../platform/device.md#usb-ownership-and-resets).

GetInfo consumes its command byte and releases request storage before preparing
the response. Parsers copy needed semantic fields and close the
request before crypto, presence waits or other PKE users. `largeBlobs.set` and
other authenticated raw CBOR spans need their own bounded copy/verification schedule.
Config streams the envelope into the shared request workspace (bounded by
the 1296-byte request limit) and authenticates only the exact subCommandParams
span. Parser events carry
consumed-byte offsets, so split headers and unknown parameters retain their exact
encoding without a second parser or re-encoding. RP spans refer to this owned
copy, never to PKE. The command is moved out before the workspace changes to its
crypto view; crypto, hashing and storage run only after request release.
A source must not become a persistent collection of offsets into PKE.

CTAP certificate and large-blob response segments require exact record reads.
A failed read closes the response source without publishing the failed chunk.

PING echoes its staged request in ascending chunks without applet or crypto
execution. As with CBOR, the source closes once on final IN completion, abort,
reset or error. The HID framing limit is 7609 response bytes. Larger results
fail with ERR_INVALID_LEN before submission. Each endpoint report stays
immutable until completion or controller reset. Retries do not reread the
source or repeat an operation.

CBOR execution begins after releasing request staging. Progress callbacks
can send KEEPALIVE at 100 ms intervals, with UPNEEDED during presence waits
and PROCESSING otherwise. A separate 64-byte control report remains under
endpoint ownership until IN completes. The callback handles same-channel
CANCEL, foreign-channel busy replies and USB reset without reentering Core
or using PKE. Same-channel INIT stays queued until the interrupted response
has been discarded. The final response waits for any control IN completion.
After a one-second stall, the link discards the logical reply while preserving
the in-flight control bytes.

Cancellation is cooperative. A synchronous primitive can finish before the
next progress check. Credential operations poll before signing work and again
after response preparation, before publishing a staged registration or sending
the first response byte. Late preparation failure closes the stream, aborts
staging and resets the CTAP session. A signature counter can already have
advanced. ClientPIN polls after key agreement and before changing a PIN or
issuing a token. The retry charge and comparison remain a single operation.
Config, credential management and large-blob writes check cancellation before
publication. A completed commit is final. Cancellation after the last check
can race normal completion. CCID retains its time-extension path.

Presence uses the common runtime gesture implementation. A predating press must
be released before a fresh press/release; successful, timed-out and cancelled
attempts all consume the gesture for PASS keyboard-output inhibition. Timeout is
CTAP `2f`; reset outside the power-on window is `30`. Neither command accepts a body.

Receive timeout occurs strictly after 800 ms since the last packet's **receipt** timestamp, using
wrapping subtraction. Process queued input before checking current time. A foreign
CID gets CHANNEL_BUSY without altering the current transaction; same-CID INIT
resynchronizes it. Wrong sequence, timeout and staging failure release unfinished
input. Bounded WINK payloads are consumed and ignored. The HID response
source is released after final IN completion or an abort/reset.
After a one-second IN stall, release the source/session but retain the
submitted report until actual completion/reset. CIU's `FlushEP` is a no-op and
must not be used as permission to overwrite endpoint-owned bytes.

## Code layout

- `applets/ctap/mod.rs`: shared CTAP request state, commands and execution.
- `applets/ctap/client_pin.rs`: incremental clientPIN/COSE schemas.
- `applets/ctap/pin.rs`: PIN crypto schedule, compact record and retry policy.
- `applets/ctap/config.rs`: streamed config schema, token authorization and atomic policy updates.
- `applets/ctap/apdu.rs`: FIDO SELECT, APDU admission and response backing.
- `runtime/ctaphid.rs`: HID channel/fragments and request/response lifetime.
  Initialization, packet receive, completed-request execution and transmit are
  separate operations. One storage state tracks released, inline or PKE input.
- `runtime/ccid.rs` and `ffi/transport/ccid`: CCID framing and endpoint handoff;
  accepted/refused RX drains its declared payload without a receive-gap deadline.
- `protocol/cbor.rs`: bounded incremental adaptation of minicbor.

## Request parsing and CBOR

HID and APDU use `ctap::Request` to consume fragments and produce an owned
`Command` or CTAP error. `Session::execute` runs only after request storage closes.
APDU and HID semantic parsing occupy alternative views of the shared session
workspace. Response cleanup preserves key agreement,
while session reset wipes authorization. HID reuses its 192-byte inline area as
its PKE read window. Prepared response reads never repeat crypto or encoding.

minicbor 2.3.0 is an unmodified upstream Git submodule at `third_party/minicbor/`, pinned to
`67b22f849a0ff12b669a0c304236ffe9744f9a79` (the release's recorded source commit).
Initialize it with `git submodule update --init --recursive`. Cargo uses the
`third_party/minicbor/minicbor` package as a path dependency with default features disabled.
The upstream BlueOak-1.0.0 license remains in the submodule.

String lengths use the same CBOR argument encoding as unsigned integers. The
adapter normalizes only their major-type bits in its bounded header buffer and
uses upstream `Decoder::u64` to decode the length. It then streams the body and
validates UTF-8 separately. No local minicbor patch or fork is required.

The adapter buffers at most a nine-byte header, container counters, and one
incomplete UTF-8 code point. minicbor interprets scalars and length headers;
`core::str::from_utf8` validates text. The adapter preserves push input across USB
and ISO APDU fragments. It enforces shortest arguments (except legacy largeBlob definite byte-string
lengths, which accept wider encodings), definite lengths, a byte
budget, depth eight and exactly one complete value. Tags/floats, invalid UTF-8,
truncation and trailing values fail. Consumer failure is terminal; provisional
events never authorize or write storage.

The clientPIN/config roots, recognized COSE maps and config parameter maps
require canonical integer-key order and unique keys. Unknown values are structurally skipped without retaining source
offsets. The decoder does not check canonical key order in skipped unknown
nested maps. Credential-map text keys longer than the 32-byte recognition
window are checked for UTF-8 and ordered by length. Bounded keys also retain
their exact ordering checks. Known fields have protocol-specific
length/type checks. Missing parameters return 0x14, wrong types 0x11, malformed CBOR
0x12, invalid protocol 0x02 and unsupported subcommands 0x3e.

## Transport-specific extended APDUs

CCID accepts short APDU envelopes up to 261 bytes and rejects bounded extended
encoding with `0x6700` before applet routing. Oversized XfrBlock payloads drain
to the declared length without PKE or a receive-gap deadline. Short ISO
command chaining and streamed GET RESPONSE remain available for PQ operations.

WebUSB receives a complete APDU of up to 288 bytes in the shared CCID/EP0
allocation before routing it. A superseding SETUP aborts partial RX without
revoking prior selection, PIN authorization or APDU chains. See
[USB ownership and resets](../platform/device.md#usb-ownership-and-resets)
for reply deadlines and completed-session retention.

NFC admits extended Lc up to 279 for ordinary applet checks. Above 279,
only standalone selected FIDO CLA `0x80`, INS `0x10` with valid P1/P2 may
stage a CTAP body in PKE. Non-FIDO requests drain and return `0x6700`.
Exactly seven bytes are Case 2E (Le, no body) and do not borrow PKE. PIV
rejects extended APDUs after transport admission.

The logical CTAP request limit is 1296 bytes and matches GetInfo. The NFC
envelope uses a 261-byte APDU window and a separate 27-byte request tail.
Staged input must be parsed and closed before crypto, presence or progress
can reuse PKE.
NFC FIDO extended responses aggregate within the current command's Le budget;
finite exhausted Le leaves a continuation for external GET RESPONSE.
An opposite-block-number R(NAK) replies with R(ACK) without advancing output.
R(ACK) advances only a pending response chain; otherwise it is ignored without
resetting selection or partial input. Retransmission uses the last Link packet,
including a control ACK, and never rereads a forward-only response source.

Interrupts publish bounded input; serialized main-loop code owns Core/PKE.
USB/RF lifecycle resets close request/response leases and invalidate stale work.

The host wire tests cover the APDU boundaries described here. Physical RF
acceptance remains open.

Unknown CBOR values have an independent four-map/array skip budget. Known
schema parents and strings consume none of this budget. The incremental decoder retains its separate eight-container
bound. Nonempty malformed CONFIG input reports its CBOR error even when the
first fragment fails; a truly bare CONFIG keeps its legacy status.

### NFC credential user presence

On NFCC, NFC power-on establishes one user-presence grant for at most
120 seconds. A spent or expired grant returns `CTAP2_ERR_UP_REQUIRED` for
credential commands that require UP. FIDO applet selection and ISO-DEP or CTAP
session resets do not replenish the grant. Silent assertions and zero-length
`pinUvAuthParam` probes leave it available.
[CTAP 2.3 §5](https://fidoalliance.org/specs/fido-v2.3-ps-20260226/fido-client-to-authenticator-protocol-v2.3-ps-20260226.html#evidence-of-user-interaction)

## Endianness and USB composition

USB SETUP fields and descriptor multibyte fields are little-endian. The USB core
already converts SETUP to native integers: class routing compares `wIndex` and
`wValue` directly, including on CIU BE8. CCID `dwLength` is also little-endian.
CTAPHID CID and BCNT, APDU extended lengths/status words, and CBOR integers are
big-endian on the wire. CID allocation is monotonic within the current boot;
channels are transport labels, not authentication capabilities.

[USB interface numbering](product-protocol.md#usb-interfaces) depends on
the enabled interfaces. All profiles with CCID advertise USB-ICC bulk
short APDU exchange (`dwFeatures=0x00020840`), IFSD 254 and a maximum message size of 271 bytes.
CTAPHID discards short transfers to avoid parsing stale bytes.

## FIDO APDU admission

FIDO APDUs require explicit SELECT-by-name after startup or slot reset.
Unselected short, chained and standalone extended FIDO requests return
`0x6A82`. Native CTAPHID CBOR execution is independent of APDU selection.
NFC requires a selected FIDO applet before staging extended request bytes.
CCID rejects extended encoding before checking selection.

### NFCCTAP_MSG polling hint

`80 10 00 00` and `80 10 80 00` both accept CBOR commands. P1 bit 7 is the
NFCCTAP_GETRESPONSE polling hint used by python-fido2. The synchronous engine
returns the response with `0x9000`. Other P1 bits and nonzero P2 return
`0x6A86` for short, chained and standalone extended FIDO APDUs.

### CCID presence polls during HID execution

The cooperative HID progress path services complete, bodyless CCID
`PC_to_RDR_GetSlotStatus` requests without borrowing Core or shared scratch.
Replies preserve the CCID slot state and sequence and retain their endpoint
buffer until IN completion. Power/reset, APDU, fragmented and body-bearing
requests remain queued for the main loop. A USB generation change never triggers
Core reset from this callback. The `usb-sessions` fixture exercises two polls,
IN backpressure, deferred power-on and cancellation inside a real HID selection
presence wait.

## ClientPIN workspace

PIN policy-only readers share one complete-record load/validation/erasure path
and return just the four public policy bytes. This is not a policy cache or a
partial-record read: malformed records and I/O failures still fail closed, and
configuration changes apply on the next command. Credential/config/PIN mutation
paths retain the full record where they need its hash or RP list.

clientPIN and hmac-secret share private agreement-key preparation. Lazy ECDH
initialization generates the key without exporting a discarded public/COSE
response; getKeyAgreement exports the cached key when requested. The fixed
81-byte status-plus-COSE response uses typed coordinate/output capacities.
MAC verification shares one native output, comparison and audited erasure;
callers retain protocol/tag-length, permission, RP binding and expiry checks.
Primitive failure remains Other, distinct from PinAuthInvalid. Key-generation
failures flow through command workspace cleanup and session invalidation.

## Parser and resident-record workspace

Private request layouts group scalar metadata before contiguous byte buffers;
these layouts are neither native ABI nor persistent record formats. Preserve
measured field order when changing them: fewer source initializers do not imply
fewer Thumb-1 instructions. Credential finish transfers an owned parameter copy,
clears the source buffers and invalidates its required-field mask. It does not
move the entire parser onto the stack or borrow PKE-backed input. Copy on the
credential/hmac parameter types supports this explicit transfer; source and
command erasure remain separate lifecycle requirements.

Strict resident scans share record loading and decoding. Callers keep their
original ordering, UV/algorithm filtering, RP grouping and cursor advancement.
Management's metadata counter retains its different behavior for malformed
records, so it does not use the strict reader. No record-count cache is added.
Attestation callers share exact key-length and required-certificate checks,
status mapping and secret cleanup.

## ML-DSA response streaming

Registration and credential management encode ML-DSA public keys with the AKP
COSE map `{1: 7, 3: algorithm, -1: public_key}`.

| Algorithm | COSE ID | Public key bytes | Signature bytes |
| --- | --- | --- | --- |
| ML-DSA-44 | -48 | 1312 | 2420 |
| ML-DSA-65 | -49 | 1952 | 3309 |
| ML-DSA-87 | -50 | 2592 | 4627 |

Full GetInfo lists `[-7, -8, -35, -53, -49, -48, -50, SM2]` in that order.
The algorithm table is shared by GetInfo, key selection, public encoding and
streamed output. SM2 configuration rejects all three ML-DSA IDs.

ML-DSA makeCredential uses the same extension encoder as classic credentials,
preserves UP/UV/ED flags and one counter increment, and splices the public bytes
after the COSE header and before extensions. The SHA-384 attestation hash covers
that exact authenticatorData followed by clientDataHash. The DER signature
is inserted once. Assertion framing includes CTAP status, credential descriptor,
resident user data and largeBlobKey, and accounts for authenticatorData when
moving into the shared stream workspace.

Credential management encodes directly from the shared resident input record,
including maximum user fields, before reusing that input for its ML-DSA seed.
The shared Working reservation separates persistent response framing from an
inner Primitive enum: classic key/input/SM2 agreement and opaque PQ state are
mutually exclusive. Classic applets receive a temporary Workspace borrow; its
528-byte output aliases the beginning of the existing 768-byte framing buffer.
Stream::transfer retains that output in place, inserts assertion authenticatorData
between its prefix and suffix, and copies the adjacent client hash and seed into
one 64-byte retained region. It wipes the classic primitive and unused framing
before initializing CryptoScratch in the inner enum. No framing-sized stack
object or second output buffer bridges this transition. Retained hash/seed bytes
are wiped after initialization on success and failure; close aborts the primitive
and clears framing, material and counters. The transfer frame returns before
primitive initialization. Full enumeration includes the registration public key.
Metadata-only enumeration omits it.

During registration the native backend can retain ML-DSA-44 and ML-DSA-65
public bytes in CryptoScratch. After hashing the public stream,
`initialize_make` calls `rewind_public` before P-384 attestation signing.
A successful rewind guarantees that the primitive has released its hardware.
The response then reads the retained key from the rewound stream. The 2592-byte
ML-DSA-87 public key exceeds the shared workspace. Its registration hashes the
public stream, closes it for attestation signing, then reopens it from the seed
for transmission. Providers without retained public bytes use the same
close-and-reopen path.

Firmware HID CBOR and APDU execution finish parsing and dispatch in a
separate frame before preparing a pending PQ response. This releases the
large parsed command object before ML-DSA stream initialization and signing.
Response backing stays in the shared workspace. The
transport execution guard still covers both stages, including keepalive and
cancellation. Classic crypto still runs while its semantic command is live;
this boundary does not establish a bound for all crypto call paths.

Both classic and PQ resident registrations stage their complete group before
response construction and publish in `Applet::complete` after command frames
return. The retained transaction owns one nonzero record ID, with no request,
workspace or PKE loan. PQ public hashing, attestation and response preparation must
succeed before publication; classic signing completes during command dispatch.
There is no transport yield between these phases. Preparation/commit errors,
close, reset and command replacement discard unpublished staging and erase
response backing. An uncertain commit may already have published, so cleanup
never compensates by deleting the destination. Shared synchronous consumers
continue to use `canokey_ctap::registration::execute`.

Applet deselection aborts staged uploads and clears assertion and management
continuations, volatile PIN authorization and key agreement.

## Packed attestation material

Every makeCredential uses packed ES384 (COSE `-35`) attestation. ADMIN INS
`0x01` accepts a 48-byte big-endian P-384 scalar. The authenticator checks for a
nonempty certificate of at most 1152 bytes before reading the attestation key.
Invalid lengths, missing material or storage errors return CTAP `0x7F` before
publishing a registration response. Temporary key material is wiped on failure.
getAssertion signs with the credential key and can run without manufacturing
attestation material.

## Reader logical power and device reset

CCID PowerOn/PowerOff and virtual PC/SC PowerICC clear APDU selection,
authorization, key agreement, continuations and pending responses. Clients
must SELECT again and obtain fresh authorization. Durable records and the
device power-on timestamp are preserved; slot reset does not restart the
authenticatorReset power-on window. Active foreign transport ownership is
protected by the transport's power-command admission checks.

## Boot and durable records

CTAP installation initializes only volatile boot state. It does not read,
rewrite or erase attestation material, SM2 settings, master, PIN/policy, counter,
largeBlob or resident records. Existing credentials survive boots with missing
manufacturing material.

Commands use shared admission functions for SM2 settings and attestation
material. Missing SM2 settings use the provisioning default. Malformed/short
settings or I/O failures reject the affected command without rewriting the
record. Nonempty attestation certificates still require an admitted readable
key. Manufacturing corruption cannot block startup and the ADMIN repair path;
this does not bypass failures to mount storage or install other applets.
CTAP-only reset retains SM2 identifiers. ADMIN factory reset removes the
SM2 record to restore the default COSE algorithm and curve identifiers.
Both preserve the attestation key and certificate.

## Credential command admission

An omitted or empty getAssertion `allowList` discovers resident credentials.
A nonempty list with no usable matching IDs returns `NO_CREDENTIALS`; it must
not fall back to discovery. The shared mixed-algorithm fixture checks both
discovery forms and rejects an unknown nonempty list.

For admitted makeCredential/getAssertion requests, empty `pinUvAuthParam` is a user-presence-gated
PIN-state probe even when `pinUvAuthProtocol` is omitted: it returns `PIN_INVALID`
when a PIN exists and `PIN_NOT_SET` otherwise. Nonempty authentication requires
a protocol; a protocol/authentication-length mismatch returns `PIN_AUTH_INVALID`.

MakeCredential accepts explicit `up: true` and requires user presence, as when
`up` is omitted. Explicit `up: false` returns `INVALID_OPTION`. GetAssertion
supports `up: false` without `hmac-secret` and rejects either boolean value of `rk` with
`UNSUPPORTED_OPTION`. Both shared parsers validate the option type first.
For both commands, an explicit `largeBlobKey` extension must be boolean true.
False returns `INVALID_OPTION` and other CBOR types return `CBOR_UNEXPECTED_TYPE`.
MakeCredential exclude-list handling still requires presence.
Core validates command options before loading PIN policy or probing PIN state.
Full dispatch can still load product SM2 settings.
On failure the outer credential owner erases workspace input, output and key bytes.

Successful boot installation restores the volatile three-attempt PIN allowance
without changing durable retries. Transport/session reset and CTAPHID INIT do
not clear temporary lockout. The UDP fixture verifies lockout across INIT and
recovery after a real simulated reboot, including durable retry preservation.

Unused RP `name` and `icon` metadata must still be CBOR text; the parser
validates their types without retaining them. HMAC-secret salt ciphertext must
encode one or two 32-byte salts (plus the protocol-2 IV); invalid sizes return
`INVALID_LENGTH`.

## Resident mutations and RP enumeration

Credential-management user updates, like deletion, return CTAP `Other` (7F) on
failed or uncertain publication. The common failure path revokes volatile
authorization and continuations. An error does not prove that the write did not
commit: reauthorize and enumerate before deciding whether to repeat the update.
An identical encoded record is acknowledged without a persistent write.

Credential-management
equal-length updates use one atomic `Storage::replace_at` transaction; size
changes, insertion and multi-member deletion stage a complete group. Registration
always stages a complete replacement, including equal-length members, before
response preparation. Both paths borrow a 1077-byte peer
reservation in unused RSA key backing, then erase it. Core releases the staging
cache lease before returning; unrelated reads and counter replacement preserve
the unpublished stage because they use separate published/temporary paths.

The shared registration engine publishes only after ordinary signing or PQ public
hashing, attestation and public response preparation succeed. Counter reservation remains its
own earlier transaction: failure may consume a counter without installing a
credential. A published new credential implies the counter was committed first.
Response preparation failures abort the stage and retain the old credential and
peers; commit errors may already have published atomically and never authorize
compensating deletion. Session cleanup erases provisional output, keys and failed
PQ streams. No new static credential buffer, persistent index, journal or format
migration is used. Size-changing mutations still copy the group; reduced backend
writes are not a claim of a particular Flash service life.

RP_BEGIN builds a representative-slot bitmap using batches of 40 complete
32-byte hashes in the shared key workspace and group-header-cached scans. At
most three passes are needed for 100 distinct RPs. RP_NEXT reads only its next
selected slot. Hash storage is erased by command cleanup and does not survive responses.
An intervening command, enumeration error, token expiry or session reset clears the cursor.

## NFC staged input and cancellation

NFC staged input checks both execution liveness and activation generation around
source reads and after source cleanup. Runtime closes the source exactly once
before applet execution; a close failure prevents execution even after complete
parsing. This includes HALT during PKE clear/release and deselect without a new
generation. Reader failures return APDU `0x6900`; cancelled activations suppress the
APDU response while deselect retains its protocol echo. IRQ callbacks only
update transport state and never reenter Core or release its active source.

See [NFC integration](../platform/nfc.md#iso-dep-frames-and-fifo-ownership)
for FIFO ownership and WTX handling.

## Authenticator data construction

AuthenticatorData construction shares one public-before-extension sequence in
`canokey_ctap::response::auth_data`. Complete classic public preparation and COSE
encoding before extension admission and ED; primitive/public-output failure
leaves ED clear. The streamed PQ branch returns after its fixed header and its
existing output owner invokes the shared outlined extension stage after public
output. Failed extension output is provisional and must be erased by the outer
owner before returning an error. Signing/publication require successful assembly;
no separate complete response or key buffer is introduced.


## ClientPIN field and peer admission

ClientPIN field and scope admission uses the shared `request::admit`. After
structural and individual field checks, it requires command fields before
rejecting forbidden legacy-token scope or a missing RP for
permissioned MC/GA tokens. A legacy getPINToken request missing agreement/hash
and carrying scope reports MissingParameter; a complete legacy request with scope
reports InvalidParameter. The admission engine performs no crypto, storage,
presence or token mutation. Product permission capabilities remain explicit.


COSE agreement parsing is structural only in both shared consumers. Command
required-field/scope admission and PIN-state admission precede ECDH; the P-256
primitive validates field bounds and curve membership before secret multiplication.
No scalar-one validation is performed while parsing ClientPIN or hmac-secret.
Consequently an invalid point cannot shadow missing fields or forbidden legacy
scope. Structurally complete invalid peers fail before KDF, decrypt or durable PIN
retry charging. The transport/runtime owner erases staged input after a parse error.

## Credential handle validation

Credential opening uses one shared tag-before-seed contract: authenticate the
handle in constant time, clear the computed tag, then derive and validate the
signing seed. Unknown schemes, bad tags, root-read failures, MAC failures and
invalid P-256/SM2 scalars leave the existing key backing erased. The single loaded
master root remains borrowed until tag/seed processing ends and is erased on all
exits; the temporary handle MAC key is also erased. Creation retries with a fresh
nonce when a scalar candidate is out of range.
Owned credential lists have already passed complete schema validation. Both
owned and borrowed list selection stop opening credentials after the first usable
match; borrowed readers still decode and validate the remaining descriptors.
Malformed tails remain errors. The first usable match supplies the selected
credential.


## Credential management admission

The common `canokey-ctap::management` engine owns request fields, required-field
admission and enumeration/continuation dispatch. RP_NEXT and CREDENTIAL_NEXT
require a matching live cursor and carry no new proof. For other subcommands,
header errors precede deferred parameter semantics. Missing authentication
returns `PUAT_REQUIRED`. A missing protocol or required RP, credential or user
field returns `MISSING_PARAMETER`.
Once those inputs are present, invalid authentication returns `PIN_AUTH_INVALID`,
including protocol and length mismatches. Delete/update verify the MAC before record reads without
refreshing token use; the matching record supplies the RP for the committing
authorization before atomic mutation. Global metadata/RP enumeration rejects an
RP-bound token even if an unrelated RP hash is supplied. User updates preserve
absent names, clear explicitly empty names and retain bounded UTF-8 truncation.
Product adapters own record IO, key/PQ response loans and workspace erasure.

## Validation

The [host test guide](../testing/README.md#transport-and-ctap-regressions) lists
the CTAP, transport and replay suites. The CIU port's `tools/hil/README.md`
documents physical transport, PIN and stack validation.
