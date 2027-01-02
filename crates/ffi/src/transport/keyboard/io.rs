// SPDX-License-Identifier: Apache-2.0
//! IRQ-visible keyboard transfer generation, separate from main-loop policy.
use crate::transport::usb_io::{ck_usb_submit, ck_usb_tx_idle};
use crate::transport::usb_locked;
use canokey_core::runtime::keyboard::Report;
use canokey_protocol::usb::*;
use core::sync::atomic::{AtomicU32, Ordering::Relaxed};
static EPOCH: AtomicU32 = AtomicU32::new(0);
pub fn ck_keyboard_packet_reset() {
    // The mask serializes the load/store pair on targets without atomic RMW.
    usb_locked(|| {
        EPOCH.store(ck_keyboard_io_epoch().wrapping_add(1), Relaxed);
        // SAFETY: The controller stopped both banks before the reset.
        unsafe { clear_press() };
    });
}
pub fn ck_keyboard_io_epoch() -> u32 {
    EPOCH.load(Relaxed)
}
// The retained cursor covers two packets. IN completion submits the
// neutral second packet even if Core is busy or CTAPHID IN is unread.
static mut PAIR: [Report; 2] = [[0; KEYBOARD_PACKET_BYTES]; 2];

/// # Safety
/// Run under the USB mask when no FIFO write can still read the press.
pub(in crate::transport) unsafe fn clear_press() {
    // SAFETY: Only the first packet is wiped. The release remains live.
    unsafe { PAIR[0] = [0; KEYBOARD_PACKET_BYTES] };
}

/// # Safety
/// Called under the USB mask with the keyboard transfer still active.
pub(in crate::transport) unsafe fn current_press() -> Report {
    // SAFETY: Only the masked sender can replace the pair.
    unsafe { PAIR[0] }
}

pub fn ck_keyboard_io_send(report: &Report, generation: u32) -> bool {
    usb_locked(|| {
        // SAFETY: The mask serializes the epoch check, copy and IN lease.
        unsafe {
            if generation != ck_keyboard_io_epoch() || ck_usb_tx_idle(EP_KEYBOARD_IN) == 0 {
                return false;
            }
            PAIR[0] = *report;
            let len = u16::try_from(size_of::<[Report; 2]>()).unwrap();
            let sent = ck_usb_submit(EP_KEYBOARD_IN, core::ptr::addr_of!(PAIR).cast(), len, 0) == 1;
            if !sent {
                clear_press();
            }
            sent
        }
    })
}
