// SPDX-License-Identifier: Apache-2.0
//! Single scalar observations use relaxed atomic loads. A snapshot grants
//! no right to access the packet. Mask USB for compound transitions, and
//! require a UsbMask for the helpers that copy or erase a mailbox.
use core::marker::PhantomData;

/// Evidence that the current serialized controller context masks USB interrupts.
/// The mask can nest, so it does not imply an exclusive borrow of any state.
pub(crate) struct UsbMask(PhantomData<*mut ()>);

/// # Safety
/// Run on the single controller context shared by the main loop and USB IRQ.
/// Host fixtures must serialize all access, including unmasked snapshots.
/// Keep the board mask in force until the closure returns.
#[inline]
pub(crate) unsafe fn with_usb_mask<T>(run: impl FnOnce(&UsbMask) -> T) -> T {
    usb_locked(|| run(&UsbMask(PhantomData)))
}

pub(crate) fn usb_locked<T>(run: impl FnOnce() -> T) -> T {
    #[cfg(not(all(
        test,
        any(feature = "usb-ccid", feature = "usb-hid"),
        not(feature = "usb-device")
    )))]
    use crate::sys::{ck_usb_dcd_lock, ck_usb_dcd_unlock};
    #[cfg(all(
        test,
        feature = "usb-ccid",
        not(feature = "usb-device"),
        not(feature = "usb-hid")
    ))]
    use crate::transport::ccid::io::tests::{ck_usb_dcd_lock, ck_usb_dcd_unlock};
    #[cfg(all(test, feature = "usb-hid", not(feature = "usb-device")))]
    use crate::transport::hid::link::tests::{ck_usb_dcd_lock, ck_usb_dcd_unlock};
    // SAFETY: The board lock masks USB interrupts and restores the returned mask after the closure.
    let mask = unsafe { ck_usb_dcd_lock() };
    let result = run();
    // SAFETY: Restore exactly the mask obtained for this invocation.
    unsafe { ck_usb_dcd_unlock(mask) };
    result
}
