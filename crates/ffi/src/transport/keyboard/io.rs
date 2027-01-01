// SPDX-License-Identifier: Apache-2.0
//! IRQ-visible keyboard transfer generation, separate from main-loop policy.
use crate::transport::usb_io::{ck_usb_configured, ck_usb_submit, ck_usb_tx_idle};
use crate::transport::usb_locked;
use canokey_core::runtime::keyboard::Report;
use canokey_protocol::usb::*;
use core::sync::atomic::{AtomicU32, Ordering::Relaxed};
static EPOCH: AtomicU32 = AtomicU32::new(0);
pub unsafe fn ck_keyboard_packet_reset() {
    // The mask serializes the load/store pair on targets without atomic RMW.
    usb_locked(|| EPOCH.store(ck_keyboard_io_epoch().wrapping_add(1), Relaxed));
}
pub fn ck_keyboard_io_epoch() -> u32 {
    EPOCH.load(Relaxed)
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
    usb_locked(|| {
        if generation != ck_keyboard_io_epoch() || report.is_null() {
            return 0;
        }
        let len = u16::try_from(KEYBOARD_PACKET_BYTES).unwrap();
        // SAFETY: The generation is current and the caller retains the report.
        u8::from(unsafe { ck_usb_submit(EP_KEYBOARD_IN, report.cast(), len, 0) } == 1)
    })
}
