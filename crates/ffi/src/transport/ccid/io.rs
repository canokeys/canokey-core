// SPDX-License-Identifier: Apache-2.0
//! IRQ mailbox and timed CCID extension lease, disjoint from Core execution.
#[cfg(all(feature = "device-runtime", not(test)))]
use crate::runtime::timer::ck_timer_set_timeout;
#[cfg(not(all(test, not(feature = "usb-device"))))]
use crate::sys::ck_platform_now;
#[cfg(all(test, feature = "usb-device"))]
use crate::transport::usb::tests::ck_timer_set_timeout;
#[cfg(not(all(test, not(feature = "usb-device"))))]
use crate::transport::usb_io::{ck_usb_configured, ck_usb_receive, ck_usb_submit, ck_usb_tx_idle};
#[cfg(all(test, not(feature = "usb-device")))]
pub(crate) mod tests;
use crate::transport::usb_locked;
use canokey_protocol::ccid::HEADER;
use canokey_protocol::usb::*;
#[cfg(all(test, not(feature = "usb-device")))]
use tests::{
    ck_platform_now, ck_timer_set_timeout, ck_usb_configured, ck_usb_receive, ck_usb_submit,
    ck_usb_tx_idle,
};
#[cfg(all(not(feature = "device-runtime"), not(test)))]
unsafe extern "C" {
    fn ck_timer_set_timeout(callback: Option<unsafe extern "C" fn()>, milliseconds: u16);
}
static mut RX: [u8; DATA_PACKET_BYTES] = [0; DATA_PACKET_BYTES];
static mut REPEAT: [u8; HEADER] = [0; HEADER];
static mut GENERATION: u32 = 0;
static mut RX_TICK: u32 = 0;
static mut REPEAT_GENERATION: u32 = 0;
static mut QUEUED: u8 = 0;
static mut REPEATING: bool = false;
static mut REPEAT_INTERVAL: u16 = 0;

// The USB mask excludes the producer until the complete previous packet is gone.
unsafe fn discard_rx() {
    // SAFETY: All callers hold the USB lock and have finished reading RX.
    unsafe {
        canokey_platform_api::MemoryBackend.wipe(&mut *core::ptr::addr_of_mut!(RX));
        QUEUED = 0;
    }
}

pub(super) fn now() -> u32 {
    // SAFETY: The caller serializes access to the controller mailbox and keeps any transfer buffer live.
    unsafe { ck_platform_now() }
}
pub unsafe fn ck_ccid_io_generation() -> u32 {
    // SAFETY: This reads the controller's IRQ-published scalar without borrowing the mailbox.
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!(GENERATION)) }
}

pub unsafe fn ck_ccid_io_pending() -> u8 {
    // SAFETY: This reads the controller's IRQ-published scalar without borrowing the mailbox.
    unsafe { u8::from(core::ptr::read_volatile(core::ptr::addr_of!(QUEUED)) != 0) }
}
pub unsafe fn ck_ccid_io_idle() -> u8 {
    // SAFETY: The USB interrupt mask serializes the mailbox access inside this closure.
    usb_locked(|| unsafe { ck_usb_tx_idle(EP_CCID_IN) })
}
pub unsafe fn ck_ccid_io_live() -> u8 {
    // SAFETY: The USB interrupt mask serializes the mailbox access inside this closure.
    usb_locked(|| unsafe {
        u8::from(REPEATING && REPEAT_GENERATION == GENERATION && ck_usb_configured() != 0)
    })
}
pub unsafe fn ck_ccid_io_submit(epoch: u32, bytes: *const u8, length: u16, zlp: u8) -> i32 {
    // SAFETY: The USB mask protects the IN lease and the caller keeps its report buffer live.
    usb_locked(|| unsafe {
        if epoch != GENERATION || (bytes.is_null() && length != 0) {
            -1
        } else {
            ck_usb_submit(EP_CCID_IN, bytes, length, zlp)
        }
    })
}
unsafe extern "C" fn repeat_tick() {
    // SAFETY: The USB interrupt mask serializes the mailbox access inside this closure.
    usb_locked(|| unsafe {
        if ck_ccid_io_live() != 0 {
            ck_ccid_io_submit(
                REPEAT_GENERATION,
                core::ptr::addr_of!(REPEAT).cast(),
                u16::try_from(HEADER).unwrap(),
                0,
            );
            ck_timer_set_timeout(Some(repeat_tick), REPEAT_INTERVAL);
        }
    });
}
pub unsafe fn ck_ccid_io_arm(epoch: u32, bytes: &[u8; HEADER], interval: u16) {
    // SAFETY: The USB interrupt mask serializes the mailbox access inside this closure.
    usb_locked(|| unsafe {
        // Never replace bytes retained by an in-flight extension transfer.
        if epoch == GENERATION && ck_usb_tx_idle(EP_CCID_IN) != 0 && interval != 0 {
            REPEAT = *bytes;
            REPEAT_INTERVAL = interval;
            REPEAT_GENERATION = epoch;
            REPEATING = true;
            ck_timer_set_timeout(Some(repeat_tick), interval);
        }
    });
}
pub unsafe fn ck_ccid_io_disarm() {
    // SAFETY: The USB interrupt mask serializes the mailbox access inside this closure.
    usb_locked(|| unsafe {
        if REPEATING {
            ck_timer_set_timeout(None, 0);
        }
        REPEATING = false;
    });
}
// Fed by the USB device glue and by the standalone CCID transport tests.
#[cfg(any(test, feature = "usb-device"))]
pub unsafe fn ck_ccid_packet_reset() {
    // SAFETY: The USB interrupt mask serializes the mailbox access inside this closure.
    usb_locked(|| unsafe {
        if REPEATING {
            ck_timer_set_timeout(None, 0);
        }
        GENERATION = GENERATION.wrapping_add(1);
        discard_rx();
        REPEATING = false;
    });
}
#[cfg(any(test, feature = "usb-device"))]
pub unsafe fn ck_ccid_packet_out(bytes: *const u8, length: u16) -> u8 {
    if length == 0 {
        return 1;
    }
    // SAFETY: The USB mask protects the RX mailbox; the controller supplies the live packet bytes.
    usb_locked(|| unsafe {
        if QUEUED != 0 || usize::from(length) > DATA_PACKET_BYTES || bytes.is_null() {
            return 0;
        }
        core::ptr::copy_nonoverlapping(
            bytes,
            core::ptr::addr_of_mut!(RX).cast(),
            usize::from(length),
        );
        RX_TICK = ck_platform_now();
        // The mailbox guard bounds length to 64 bytes.
        QUEUED = u8::try_from(length).unwrap();
        0
    })
}
/// None means the caller's epoch expired. A live, empty mailbox yields Some(0).
pub unsafe fn ck_ccid_io_take(
    epoch: u32,
    output: &mut [u8; DATA_PACKET_BYTES],
    tick: &mut u32,
) -> Option<usize> {
    // SAFETY: The mask keeps the packet and its arrival time stable until release.
    usb_locked(|| unsafe {
        if epoch != GENERATION {
            return None;
        }
        let n = usize::from(QUEUED);
        if n != 0 {
            output[..n].copy_from_slice(&RX[..n]);
            *tick = RX_TICK;
            discard_rx();
            ck_usb_receive(EP_CCID);
        }
        Some(n)
    })
}

/// Take only a complete, bodyless slot poll. Other commands stay queued for
/// the main loop; a progress callback must never trigger Core dispatch/reset.
#[cfg(all(feature = "usb-device", feature = "usb-hid"))]
#[cfg_attr(test, allow(dead_code))]
pub unsafe fn take_presence(epoch: u32, output: &mut [u8; HEADER]) -> bool {
    // SAFETY: The USB interrupt mask serializes the mailbox access inside this closure.
    usb_locked(|| unsafe {
        if epoch != GENERATION
            || usize::from(QUEUED) != HEADER
            || RX[0] != canokey_protocol::ccid::SLOT_STATUS
            || RX[1..5] != [0; 4]
        {
            return false;
        }
        output.copy_from_slice(&RX[..HEADER]);
        discard_rx();
        ck_usb_receive(EP_CCID);
        true
    })
}
