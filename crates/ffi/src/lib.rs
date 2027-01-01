// SPDX-License-Identifier: Apache-2.0
#![no_std]
#![deny(clippy::undocumented_unsafe_blocks, clippy::missing_safety_doc)]
#[cfg(test)]
extern crate std;
#[cfg(all(
    test,
    any(
        feature = "nfc",
        feature = "usb-ccid",
        feature = "usb-hid",
        feature = "usb-keyboard"
    )
))]
// Each user has its own narrower feature gate; some profiles have none.
#[allow(dead_code)]
static TRANSPORT_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
// Runtime entrypoints use the same serialized, lazy BSS initialization
// pattern. Keeping it in one macro prevents the READY flag and constructor
// safety contract from drifting between CORE and HID state.
#[macro_export]
macro_rules! lazy_state {
    ($state:ident, $ready:ident, $ty:ty, $init:expr, $initializer:ident, $getter:ident) => {
        static mut $state: core::mem::MaybeUninit<$ty> = core::mem::MaybeUninit::uninit();
        static mut $ready: bool = false;

        #[cold]
        #[inline(never)]
        unsafe fn $initializer(state: *mut $ty) {
            let initial = $init;
            // SAFETY: The caller supplies the exclusive, aligned MaybeUninit storage for this state.
            unsafe { state.write(initial) }
        }

        #[inline]
        unsafe fn $getter<R>(run: impl FnOnce(&mut $ty) -> R) -> R {
            // Share the readiness check across callbacks without returning
            // a long-lived mutable reference. Keep construction off hot stacks.
            #[inline(never)]
            unsafe fn initialized() -> *mut $ty {
                let state = core::ptr::addr_of_mut!($state).cast::<$ty>();
                // SAFETY: The caller serializes initialization and all later accesses.
                unsafe {
                    if !$ready {
                        $initializer(state);
                        $ready = true;
                    }
                }
                state
            }
            // SAFETY: The caller exclusively owns this state for run. Its
            // borrow is scoped to the callback and cannot escape through R.
            unsafe { run(&mut *initialized()) }
        }
    };
}
#[cfg(any(
    feature = "callback-provider",
    all(test, any(feature = "nfc", feature = "usb-ccid", feature = "usb-hid"))
))]
mod callback_provider;
pub mod entry;
#[cfg(feature = "callback-provider")]
pub use callback_provider::CallbackProvider;
#[cfg(all(
    feature = "device-runtime",
    not(any(feature = "usb-device", feature = "nfc"))
))]
compile_error!("device-runtime needs the usb-device or nfc transport");
mod runtime;
mod sys;
mod transport;
#[cfg(feature = "usb-hid")]
pub use transport::hid::{
    io::{ck_hid_packet_reset, out_event, rx_can_accept},
    link::{ck_hid_executing, ck_hid_progress},
};
#[cfg(feature = "nfc")]
pub use transport::nfc::{ck_nfc_configure, ck_nfc_set_mode, ck_nfc_silence};
// Platform adapters and generated product bindings share one port namespace.
pub use canokey_core::{Core, Platform, Reply, platform_api};
