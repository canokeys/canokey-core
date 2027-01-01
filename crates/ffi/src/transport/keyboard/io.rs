// SPDX-License-Identifier: Apache-2.0
//! IRQ-visible keyboard transfer generation, separate from main-loop policy.
use crate::transport::usb_io::{ck_usb_configured, ck_usb_submit, ck_usb_tx_idle};
use crate::transport::{IrqScalar, usb_locked, with_usb_mask};
use canokey_core::runtime::keyboard::Report;
use canokey_protocol::usb::*;
static EPOCH: IrqScalar<u32> = IrqScalar::new(0);
pub unsafe fn ck_keyboard_packet_reset() {
    // SAFETY: The USB interrupt mask serializes the mailbox access inside this closure.
    unsafe { with_usb_mask(|mask| EPOCH.set(mask, EPOCH.get(mask).wrapping_add(1))) }
}
pub unsafe fn ck_keyboard_io_epoch() -> u32 {
    // SAFETY: This reads the controller's IRQ-published scalar without borrowing the mailbox.
    unsafe { EPOCH.snapshot() }
}
pub unsafe fn ck_keyboard_io_configured() -> u8 {
    // SAFETY: The USB interrupt mask serializes the mailbox access inside this closure.
    usb_locked(|| unsafe { ck_usb_configured() })
}
pub unsafe fn ck_keyboard_io_idle() -> u8 {
    // SAFETY: The USB interrupt mask serializes the mailbox access inside this closure.
    usb_locked(|| unsafe { ck_usb_tx_idle(EP_KEYBOARD_IN) })
}
pub unsafe fn ck_keyboard_io_send(report: *const Report, generation: u32) -> u8 {
    // SAFETY: The USB mask protects the IN lease and the caller keeps its report buffer live.
    unsafe {
        with_usb_mask(|mask| {
            let ok = generation == EPOCH.get(mask)
                && !report.is_null()
                && ck_usb_submit(
                    EP_KEYBOARD_IN,
                    report.cast(),
                    u16::try_from(KEYBOARD_PACKET_BYTES).unwrap(),
                    0,
                ) == 1;
            u8::from(ok)
        })
    }
}
