# AGENTS.md — canokey-core

## Current repository

CanoKey Core is a Rust workspace. See [README](README.md),
[architecture](docs/architecture/README.md) and [testing](docs/testing/README.md).
The eight product crates are `crates/protocol`, `crates/ctap`,
`crates/transport`, `crates/platform-api`, `crates/crypto-backend`,
`crates/core`, `crates/ffi` and `crates/virtual-card`. The test card is in `tests/card`.
Platform callback headers and C contract projections are in `crates/platform-api/include`;
the crypto facade ABI is in `crates/crypto-backend/include`, its C facades in
`crates/crypto-backend/c`, and C support headers for platform code in `include`. Dependencies in `third_party/` are Git submodules;
retain their gitlinks and pinned revisions when relocating them.

## Boundaries

- `core` is `no_std` and forbids unsafe code. Keep applet policy, authorization,
  wire adapters, record codecs and repositories here; shared mechanisms must
  not depend on applets. Cross-applet orchestration belongs in `flows`.
- `protocol` owns wire encoding and parsing. `transport` owns the
  transport engine and the CCID, CTAPHID, NFC and USB state machines.
- `crates/ctap` owns product-independent request parsing, schemas, streaming
  and session contracts. `crates/core/src/applets/ctap` owns applet policy,
  storage and response backing.
- `platform-api/contracts` contains safe capability contracts; `binding.rs` selects
  outer static production or injectable test bindings; generic `Platform`
  families carry capability types through core routing. `crypto-backend` owns
  reusable C crypto imports; device/storage C calls belong to the outer platform or
  the `ffi/callback_provider` fixture projection. Presence policy stays portable.
  Do not re-export native adapters through core. Keep safe default erasure
  available through the binding API for workspace cleanup.
- `ffi/runtime`, `ffi/transport` and `ffi/callback_provider` own lifecycle integration,
  hardware-facing transport facades and C-callback fixture bindings. Product C
  entrypoints belong to the platform; PC/SC exports belong to virtual-card.
  Validate raw pointer/length pairs and preserve alias-safe in-place APDUs.
- Only serialized main-loop execution may enter the core. Interrupts queue
  events; no callback may reenter an active mutable runtime borrow.
- Root Cargo owns Rust builds. Root CMake owns host/native composition; do not
  restore a second build entrypoint inside `crates`. Profiles express explicit
  applet sets; custom applet selection must not install unrelated applets.

## Compatibility and resources

- Preserve AIDs, commands, algorithms, wire encodings, defaults, retry ordering,
  and authentication policy during structural changes. Document intentional
  protocol changes near the corresponding applet and add coverage.
- Keep record formats stable during structural changes unless the change
  intentionally updates the format. Apply the target platform's policy for
  reading or migrating data written by earlier firmware versions.
- Session ownership is shared across HID, CCID, WebUSB and NFC. Use one shared
  transient workspace, never independent per-applet worst-case buffers.
- No dynamic allocation in firmware. Use the CIU port's documented call-path stack
  budget, including callers and interrupt frames. Other platforms must
  document their own budget. Preserve source optimization and LTO settings
  when moving build inputs.
- Stream large APDU bodies, key imports, certificates, public-key encodings and
  responses. Do not increase short APDU buffers to avoid streaming. The bounded
  standalone extended FIDO-over-NFC path does not authorize general extended APDUs;
  CCID uses short APDUs and chaining.
- PKE memory is transient staging, not durable request state. Fully parse staged
  bytes before crypto, progress callbacks, keepalive, presence waits or session
  yield can clobber them. Preserve only necessary bounded semantic fields.
- Never use Flash as generic RX scratch. Persistent writes need a protocol-owned
  purpose and explicit authorization, bounds, cleanup and wear considerations.
- Close response/input leases on completion, replacement, failure and reset.
  `GET RESPONSE` must not expose a stale chain. Cross-transport preemption must
  preserve ownership/security rules and invalidate stale generations.
- Do not format storage on mount failure or silently reinterpret old record layouts.
  Compact Rust record IDs map to two-character hexadecimal names; provision fresh
  storage for incompatible layout changes. Host virtual storage is a versioned
  record image, not a LittleFS image.
- Keep CCID slot-status polling live during FIDO presence/progress. It must not
  execute arbitrary APDUs or discard queued power/reset requests during release.

## Crypto contracts

- Preserve weak-symbol override APIs, CRT validation, peer-point checks and
  secret wiping. Native primitive implementations remain in canokey-crypto or
  the platform; retain platform overrides when the generic PSA wrapper is inactive.
- RSA imports and private operations reject inconsistent CRT components; never
  repair imported DP/DQ/QP. Use-time verification remains required.
- Weierstrass ECDH validates field bounds and curve membership before multiplying.
  X25519 rejects all-zero results. SM2 agreement validates both peer points and
  rejects infinity, with initiator-Z-first KDF ordering; plain SM2 ECDH stays rejected.
- Preserve hedged production ML-DSA signing; deterministic behavior is restricted
  to explicitly selected KAT modes. No heap allocations or unconditional logging.

## Validation and conventions

Use English for source comments, docs and diagnostics. Use explicit Rust endian
conversions at wire boundaries. C glue uses existing endian helpers and
`DBG_MSG`/`ERR_MSG`, not new bare printf calls in production library code.
Keep feature guards and zero-applet builds valid. Public declarations must match
C/Rust ABI sizes and signatures.

Run the affected Rust suites and CTest integrations described in
[testing](docs/testing/README.md). For shared Core, crypto or build changes on CIU,
check Dev, Canary, Canary 2 and Air. Preserve the 48-vector/ResumeLoader boot gate. Record
pre-existing overflow separately; never flash oversized diagnostic images.
Linux ASan/LeakSanitizer results are required before claiming native cleanup is
leak-free. Physical tests mutate credentials and need a dedicated resettable device.
