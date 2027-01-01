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
        fn $initializer(state: &mut core::mem::MaybeUninit<$ty>) {
            state.write($init);
        }

        /// # Safety
        /// Serialize access to this state, including its initializer and all
        /// callbacks. Neither interrupts nor nested calls may borrow it.
        #[inline]
        unsafe fn $getter<R>(run: impl FnOnce(&mut $ty) -> R) -> R {
            // Share the check across callbacks. Keep construction off hot stacks.
            #[inline(never)]
            fn initialize<'a>(
                state: &'a mut core::mem::MaybeUninit<$ty>,
                ready: &mut bool,
            ) -> &'a mut core::mem::MaybeUninit<$ty> {
                if !*ready {
                    $initializer(state);
                    *ready = true;
                }
                state
            }
            // SAFETY: The caller exclusively owns both globals through run.
            let (state, ready) = unsafe {
                (
                    &mut *core::ptr::addr_of_mut!($state),
                    &mut *core::ptr::addr_of_mut!($ready),
                )
            };
            let state = initialize(state, ready);
            // SAFETY: Only initialize sets this state's flag, after writing
            // the value. The callback cannot return its borrow through R.
            run(unsafe { state.assume_init_mut() })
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
