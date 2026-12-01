# Runtime entrypoints and C ABI

This crate composes the safe core with platform capabilities and runs the device
lifecycle and USB, HID, CCID, keyboard, WebUSB and NFC transports. Rust hosts and
firmware supply their own `entry::Provider`; product C exports belong to
the outer platform.

Default features are empty. The explicit `callback-provider` feature selects
the `CallbackProvider` over imported C callbacks for the LittleFS fault-injection fixture. It does not
export a C API. Its C import declarations and generated contract constants live
in `crates/platform-api/include`; native crypto imports belong to `crypto-backend`.
The PC/SC plugin's external ABI belongs to the virtual-card crate.

See [architecture](../../docs/architecture/README.md) for serialization and buffer
ownership. No applet policy belongs here.
