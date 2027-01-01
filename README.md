# CanoKey Core

CanoKey Core is a Rust implementation of FIDO2, OpenPGP, PIV, OATH,
ADMIN/PASS and NDEF. It owns applet policy, APDU sessions and transport state
machines. Platform repositories supply hardware drivers and firmware startup.

## Repository

| Directory | Responsibility |
| --- | --- |
| `crates/core` | Safe applets, shared mechanisms, session runtime and workflows |
| `crates/protocol` | Wire encoding and parsing |
| `crates/ctap` | Product-independent CTAP request parsing, schemas, streaming and sessions |
| `crates/transport` | Transport engine and CCID, CTAPHID, NFC and USB state machines |
| `crates/platform-api` | Safe capability contracts, static and dynamic binding, and C contract headers in `crates/platform-api/include` |
| `crates/crypto-backend` | `Crypto` backend over canokey-crypto: Rust imports, their C facades in `crates/crypto-backend/c` and C ABI headers in `crates/crypto-backend/include` |
| `crates/ffi` | C ABI, serialized runtime access and hardware-facing transport integration |
| `crates/virtual-card` | Host storage and virtual-card integration; private C glue in `c/` |
| `include` | C support headers for platform code |
| `tests/card` | Rust test card and regression harnesses |
| `tests` | Native, cross-language, PC/SC and hardware tests |
| `cmake` | Cargo integration, host profiles and build helpers |
| `third_party` | Pinned Git submodules: canokey-crypto, LittleFS and minicbor |
| `docs` | Current architecture, applet contracts, platform integration and testing |

CTAP applet policy, storage and response backing live in
`crates/core/src/applets/ctap`.

## Build and test

Initialize pinned dependencies with `git submodule update --init --recursive`.
The root `rust-toolchain.toml` selects the supported Rust toolchain.
The native crypto build and integration tests need Python packages; install them
in a virtual environment:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r tests/integration/requirements.txt
```

Then build and test, passing that interpreter to CMake:

```sh
cargo test -p canokey-protocol
cargo test -p canokey-core --features admin,pass,oath,openpgp,piv,ctap,ndef
cmake -S . -B build/host -DENABLE_TESTS=ON -DCMAKE_BUILD_TYPE=Debug \
  -DPython3_EXECUTABLE="$PWD/.venv/bin/python"
cmake --build build/host --parallel 2
ctest --test-dir build/host --output-on-failure
```

Cargo owns Rust compilation and unit tests. The root CMake entrypoint composes
native dependencies, host executables and cross-language tests. `crates/` has
no independent CMake entrypoint. See [testing](docs/testing/README.md) for
prerequisites, feature profiles, sanitizers and external-client tests.

## Documentation

- [Architecture and boundaries](docs/architecture/README.md)
- [Applet contracts](docs/README.md)
- [Product protocols and compatibility](docs/applets/product-protocol.md)
- [Host virtual card](crates/virtual-card/README.md)
- [Contributor instructions](AGENTS.md)

For firmware builds, hardware validation and resource limits, use the target
platform repository.

Licensed under [Apache-2.0](LICENSE).
