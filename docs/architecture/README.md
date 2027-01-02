# Architecture

Start with [firmware execution and buffer ownership](execution.md) for boot,
USB reset, nested progress and NFC sequence diagrams.

The root Cargo workspace contains eight product crates and the test card crate.

| Component | Owns | Dependencies |
| --- | --- | --- |
| protocol | Wire encoding and parsing for APDU, TLV, CBOR and transport frames | None in production |
| ctap | Product-independent CTAP parsing, schemas, streaming and sessions | protocol, platform-api, minicbor for schema and code generation |
| transport | Transport engine and CCID, CTAPHID, NFC and USB state machines | protocol |
| platform-api | Capability contracts and backend binding | None |
| core | Applets, authorization, records, session routing and workflows | ctap, transport, protocol, platform-api |
| ffi | Pointer validation, serialized runtime access, IRQ/main-loop handoff | core, transport, protocol, platform-api, optional crypto-backend |
| crypto-backend | Applet selection and native `Crypto` adapter | platform-api, canokey-crypto-native and C primitives |
| virtual-card | Host storage and virtual-card integration | ffi, core, crypto-backend, protocol, platform-api |
| `tests/card` | Test card and regression fixtures | core, protocol, platform-api, crypto-backend, optional ffi |

`core` is `no_std` and forbids unsafe code. Applet-local wire adapters, services,
record codecs and repositories stay together. Shared mechanisms do not depend
on applets; `flows/` owns explicit cross-applet reset, OATH/PASS binding and
credential-output workflows.
The registry routes operations without absorbing applet policy.

`crates/ctap` defines the reusable CTAP contracts. The applet at
`crates/core/src/applets/ctap` applies product policy, manages storage and owns
the shared CTAP2 session and response backing for HID and APDU transports.
`ctap/apdu.rs` handles FIDO SELECT and ISO command envelopes. ADMIN invokes typed CTAP
provisioning/settings services; the certificate transaction owns its complete
begin/append/commit/abort lifecycle.

Runtime validates factory-reset presence, inhibits keyboard output and revokes
sessions before publishing the serial, validity byte and CRC. `flows/factory_reset.rs`
resets NDEF, CTAP, PASS, OATH, OpenPGP and PIV, then restores configuration
and the ADMIN PIN. It deletes the reset record last. A remaining record
requires replay before applet installation. OATH/PASS flows
unlink references before deleting credentials and bind HOTP using metadata only.

Presence hooks report an attempted wait or poll, including timeout/cancellation.
Runtime consumes `take_presence_attempt()` to prevent the same input epoch from
producing PASS output. Product feature names and consumer feature guards remain
intentional composition/code-elimination choices.

## Transport ownership

| Transport | protocol | transport | ffi/transport |
| --- | --- | --- | --- |
| CCID | Packet fields and framing | APDU/slot state machine and response leases | IRQ mailbox, timed extensions and serialized execution |
| CTAPHID | Report framing and command/error values | Reassembly, channel and execution policy | USB mailbox, progress and shared-runtime arbitration |
| NFC | ISO-DEP block encoding | ISO-DEP state machine, FM11NT I/O policy and provisioning | IRQ/timer handoff, chip callbacks and serialized execution |
| USB and WebUSB | USB setup fields | USB control and lifecycle state machines | EP0 mailbox and shared-runtime arbitration |

Core composes the portable engine with applet routing and policy.
`crates/core/src/runtime/webusb.rs` owns WebUSB APDU transactions and
`crates/core/src/runtime/usb/bos.rs` owns BOS, URL and Microsoft OS descriptors.

## Ports and bindings

`platform-api/src/contracts/` defines safe services and value types. `binding.rs`
defines `Platform<'a, B>` with four disjoint capability borrows. `Backends`
and `BackendTypes` carry storage/crypto/device/memory types through static core
routing. Core APIs accept a generic family and re-export contracts plus Platform;
they do not select native adapter types. Rust fakes can compose concrete families.
CIU and host select their own Providers for installation and transport execution.
CIU also owns `ck_device_main`, selecting the same Provider for boot, keyboard,
NFC, serial and cooperative progress. The optional FFI `callback-provider`
projection selects native callback imports for explicit storage fixtures, without
exporting a C API. It uses concrete aliases for `static-backend` and trait objects
for dynamic binding; `dynamic-backend` wins when feature unification enables both.
Device and storage adapters belong to CIU, host or this fixture projection.
Native crypto adapters belong to `crypto-backend`. The portable `Polling` state machine stays in platform-api contracts;
the actual presence latch belongs to each outer device adapter.
Portable volatile erasure lives in `platform-api/src/memory.rs`.
The safe `default_memory()` binding supplies erasure for compatibility methods
that have no borrowed Platform; it does not construct a hardware session.

Firmware retains static dispatch without heap allocation or additional buffers.
Runtime methods are generic over the capability family, while stored applet and
transport state remains backend independent. Native constructors for storage,
crypto and device remain unsafe and are
used at the serialized outer composition boundary.

`entry::engine::with_core` is an unsafe shared-runtime entrypoint. Its
caller must serialize all Core access, retain the installed Provider, and
exclude recursive entry from the closure or progress callbacks. Safe applet
tests instead own a local `Core`; they do not borrow the global runtime.

## FFI and native code

`ffi/src/runtime/` integrates device lifecycle
and timers. `transport/` groups CCID, HID, keyboard, USB, WebUSB and NFC facades.
`callback_provider/` assembles the C-callback fixture capability bundle. Transport facades manage buffers,
progress and arbitration; credential policy and record interpretation stay in core.

Platform callback declarations and generated C contracts are in `crates/platform-api/include/`. Production
entrypoints and their generated header belong to the platform. The crypto ABI in
`crates/crypto-backend/include/` covers native key and stream adapters in
`crates/crypto-backend/c/` and the Rust incremental digest adapter in
`crates/crypto-backend/src/digest.rs`. Digest backend selection (`USE_MBEDCRYPTO`
PSA versus platform-native SHA-384) lives in the C bridge in `key_crypto.c` so
both firmware and the host card link the same primitives. C support headers for
platform code are in
`include/`. The POSIX-cancellable PC/SC wait is private to `crates/virtual-card/c/`.
Cryptographic primitives and LittleFS remain
pinned submodules; neither C applets nor the historical transport stack are linked.

## Resource and lifetime contracts

One session owns transient applet state across CCID, HID, WebUSB and NFC.
Large command/response data is streamed; do not add per-applet maximum buffers.
PKE staging is valid only until a potentially clobbering crypto/progress operation.
Parse input and preserve only bounded semantic state before yielding, waiting
for presence or invoking crypto. Response streams release leases on completion,
replacement, failure or reset. USB interrupts queue events; only serialized
main-loop code enters the runtime. Reset invalidates generations without freeing
memory still borrowed by an active operation.
After global USB reset/reconfiguration, data callbacks and submissions remain
closed until serialized reset service acknowledges the current mailbox generation.
A reset during cleanup invalidates that acknowledgement. Service rearms OUT
reception once. WebUSB command SETUP follows the same readiness gate; status
and standard EP0 enumeration remain independent of application admission.
Response fetch also requires readiness. Global reset retains nonexecuting
WebUSB status until serialized class initialization, without exposing old bytes.
Executing calls are cancelled immediately and cannot publish their old result.
Local EP0 failures/reset remain distinct from global lifecycle initialization.

Keep authentication, persistent record encodings, retry ordering and wire behavior
unchanged during structural refactors. Platform-specific Flash and stack limits
remain binding; directory organization is not a resource optimization.

## Native adapter selection

Core depends on platform-api with default features disabled. Rust test compositions
use capability contracts and depend directly on the `canokey-crypto-backend`
crate for C primitives. Platform-api has no native adapter dependency. CIU
implements device/storage traits in its own crate. The FFI
device/storage fixture adapters compile only for `callback-provider`
or unit-test substitution.

Applet features are the only selection interface between crates; each crate
maps applet names to what it compiles, exactly once:

| Crate | Maps applets to |
| --- | --- |
| platform-api | the `storage-staging` contract and applet-specific crypto methods |
| crypto-backend | Shared Rust capabilities and C primitives (`platform-hmac`, `platform-mac`, `platform-key`, …) |
| ffi | C-callback capabilities (`storage`, `platform-device`, `platform-serial`) |

Consumers forward applet names, never another crate's capability features;
CIU's record storage, which selects `platform-random` directly, is the one
exception.

[crypto-backend](../../crates/crypto-backend/Cargo.toml) maps applets to
[shared Rust capabilities](../../third_party/canokey-crypto/rust/README.md)
from the same checkout as the C library. The serialized backend owns one
native token. PASS requires the HMAC-SHA1 method in the platform contract.
A native backend built without `platform-hmac` cannot implement that contract
when PASS is enabled. OATH selects all three HMACs. CTAP
selects SHA-256 and HMAC-SHA256/512. Core maps MAC selectors and clears
unused output bytes. `c/mac_crypto.c` checks native reservations against
the ABI used by Rust.

Key applets borrow the session workspace for ECC public-key export.
The C adapters pass its fixed scratch size to the shared signer so LTO
can discard the standalone path. Core retains streaming state, record
codecs and authorization.

`Crypto` methods have no default bodies and crypto-backend compiles each one
under the trait's own applet condition. An applet enabled in platform-api
without the matching crypto-backend applet therefore fails to build instead
of returning `Failure` at run time. Test doubles list the methods they do not
support with `canokey_platform_api::unsupported_crypto!`.

## Product request limits

CanoKey sets a 1296-byte logical CTAP request budget in `crates/core/src/config.rs`.
`canokey_ctap::config::RequestConfig<L>` derives the GetInfo value, CBOR parser
budget (one byte less for the command) and owned algorithm capacity from
`canokey_platform_api::RequestLimits`. HID, PC/SC and APDU chain admission use
the same profile. Other products can supply a different profile without
changing wire framing. CCID still accepts only short APDUs with chaining.

HID and standalone extended FIDO over NFC also check the staging provider's
capacity before acquiring scratch. On CIU both use `PKE_LEASE_CTAP`. Acquiring
again fails even for the same owner. Clearing ends data access and permits
one matching release. Response and native-message limits are independent.

The owned parser reserves one algorithm slot per conservative 20 wire bytes.
A minimal complete public-key parameter map is 22 bytes, so that capacity cannot
fill before the message limit. The divisor preserves existing capacities of 64
at 1296 bytes and 102 at 2048 bytes. Borrowed parsers do not allocate that array.
