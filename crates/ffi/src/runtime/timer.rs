// SPDX-License-Identifier: Apache-2.0
//! One transport timer lease, disjoint from Core and its shared workspace.
#[cfg(test)]
use super::device::tests::hal::{ck_timer_arm, usb_locked as timer_locked};
#[cfg(not(test))]
use crate::sys::ck_timer_arm;
#[cfg(all(not(test), feature = "usb-device"))]
use crate::transport::usb_locked as timer_locked;
#[cfg(all(not(test), not(feature = "usb-device"), feature = "nfc"))]
fn timer_locked<T>(run: impl FnOnce() -> T) -> T {
    // SAFETY: The NFC lock preserves nesting when the timer is armed inside chip I/O.
    unsafe {
        let mask = crate::sys::ck_nfc_io_lock();
        let result = run();
        crate::sys::ck_nfc_io_unlock(mask);
        result
    }
}
type Callback = unsafe extern "C" fn();
static mut CALLBACK: Option<Callback> = None;
///
/// # Safety
/// A supplied callback must be callable from the board timer IRQ and remain valid until invoked or replaced.
pub unsafe fn ck_timer_set_timeout(next: Option<Callback>, milliseconds: u16) {
    // SAFETY: The board interrupt mask serializes access to the board's timer callback slot.
    timer_locked(|| unsafe {
        ck_timer_arm(0);
        // A zero duration cancels the lease, including any stale IRQ callback.
        CALLBACK = if milliseconds == 0 { None } else { next };
        if next.is_some() && milliseconds != 0 {
            ck_timer_arm(milliseconds);
        }
    });
}
///
/// # Safety
/// Call from the board timer IRQ after acknowledging the timer event.
pub unsafe fn ck_timer_irq() {
    // SAFETY: The board interrupt mask serializes access to the board's timer callback slot.
    let next = timer_locked(|| unsafe {
        ck_timer_arm(0);
        core::ptr::addr_of_mut!(CALLBACK).replace(None)
    });
    // Drop the old lease before calling out so the callback may rearm itself.
    // Only transport callbacks may register here: never Core/storage/crypto.
    if let Some(next) = next {
        // SAFETY: The board interrupt mask serializes access to the board's timer callback slot.
        unsafe {
            next();
        }
    }
}
