// SPDX-License-Identifier: Apache-2.0
//! USB IRQ report mailbox and reset epochs, disjoint from CTAPHID execution.
#[cfg(all(test, not(feature = "usb-device")))]
use super::link::tests::ck_platform_now;
#[cfg(not(all(test, not(feature = "usb-device"))))]
use crate::sys::ck_platform_now;
use crate::transport::lock::UsbMask;
use crate::transport::usb_io::{ck_usb_configured, ck_usb_receive, ck_usb_submit, ck_usb_tx_idle};
use crate::transport::{IrqScalar, usb_locked, with_usb_mask};
use canokey_protocol::usb::*;

type Report = [u8; DATA_PACKET_BYTES];
static mut INCOMING: Report = [0; DATA_PACKET_BYTES];
static QUEUED: IrqScalar<bool> = IrqScalar::new(false);
static RESET: IrqScalar<bool> = IrqScalar::new(false);
static EPOCH: IrqScalar<u32> = IrqScalar::new(0);
static RECEIVED: IrqScalar<u32> = IrqScalar::new(0);

// Only these operations touch INCOMING. None borrows the report across a
// controller call, even when a nested USB mask is acquired during reset.
fn copy_input(mask: &UsbMask, report: &mut [u8], generation: u32) -> bool {
    if generation != EPOCH.get(mask) || !QUEUED.get(mask) || report.len() > DATA_PACKET_BYTES {
        return false;
    }
    // SAFETY: The mask excludes IRQ replacement. No reference leaves the copy.
    report.copy_from_slice(unsafe { &INCOMING[..report.len()] });
    true
}

fn discard_input(mask: &UsbMask) {
    // SAFETY: The masked wipe has no callbacks and no report borrow survives it.
    canokey_platform_api::MemoryBackend.wipe(unsafe { &mut *core::ptr::addr_of_mut!(INCOMING) });
    QUEUED.set(mask, false);
}

/// # Safety
/// Only the serialized USB IRQ producer may act on the receive mailbox snapshot.
pub unsafe fn rx_can_accept() -> u8 {
    // SAFETY: The producer reads a single IRQ-published flag.
    unsafe { u8::from(!QUEUED.snapshot()) }
}

/// # Safety
/// The serialized USB IRQ producer supplies a full readable HID report distinct
/// from the mailbox, or a null pointer to reject the event.
pub unsafe fn out_event(data: *const u8) -> u8 {
    // SAFETY: The IRQ supplies one live report disjoint from the masked mailbox.
    unsafe {
        with_usb_mask(|mask| {
            if QUEUED.get(mask) || data.is_null() {
                return 0;
            }
            data.cast::<Report>()
                .copy_to_nonoverlapping(core::ptr::addr_of_mut!(INCOMING), 1);
            RECEIVED.set(mask, ck_platform_now());
            QUEUED.set(mask, true);
            1
        })
    }
}

/// # Safety
/// Serialize endpoint reset with the USB IRQ producer, after discarding any stale hardware transfer.
pub unsafe fn ck_hid_packet_reset() {
    let reset = |mask: &UsbMask| {
        EPOCH.set(mask, EPOCH.get(mask).wrapping_add(1));
        RESET.set(mask, true);
        discard_input(mask);
    };
    // SAFETY: Reset runs on the serialized controller context.
    unsafe { with_usb_mask(reset) }
}

pub unsafe fn ck_hid_io_epoch() -> u32 {
    // SAFETY: The serialized loop samples one aligned IRQ-published generation.
    unsafe { EPOCH.snapshot() }
}

pub unsafe fn ck_hid_io_reset_pending() -> u8 {
    // SAFETY: The serialized loop samples one IRQ-published flag.
    unsafe { u8::from(RESET.snapshot()) }
}

pub unsafe fn ck_hid_io_ack_reset(generation: u32) {
    let acknowledge = |mask: &UsbMask| {
        if EPOCH.get(mask) == generation {
            RESET.set(mask, false);
        }
    };
    // SAFETY: The serialized loop acknowledges only the reset it serviced.
    unsafe { with_usb_mask(acknowledge) }
}

pub unsafe fn ck_hid_io_configured() -> u8 {
    // SAFETY: The USB interrupt mask serializes the mailbox access inside this closure.
    usb_locked(|| unsafe { ck_usb_configured() })
}
pub unsafe fn ck_hid_io_idle() -> u8 {
    // SAFETY: The USB interrupt mask serializes the mailbox access inside this closure.
    usb_locked(|| unsafe { ck_usb_tx_idle(EP_HID_IN) })
}

pub unsafe fn ck_hid_io_peek(report: &mut [u8], generation: u32) -> bool {
    // SAFETY: Only the serialized loop inspects the mailbox.
    unsafe { with_usb_mask(|mask| copy_input(mask, report, generation)) }
}

pub unsafe fn take(report: &mut Report, tick: &mut u32, generation: u32) -> bool {
    // SAFETY: Snapshot, wipe and release the same report before another IRQ can enqueue one.
    unsafe {
        with_usb_mask(|mask| {
            if !copy_input(mask, report, generation) {
                return false;
            }
            *tick = RECEIVED.get(mask);
            discard_input(mask);
            ck_usb_receive(EP_HID);
            true
        })
    }
}

pub unsafe fn ck_hid_io_consume(generation: u32) {
    let consume = |mask: &UsbMask| {
        if generation == EPOCH.get(mask) {
            discard_input(mask);
        }
    };
    // SAFETY: The serialized loop consumes only the observed generation.
    unsafe { with_usb_mask(consume) }
}

pub unsafe fn ck_hid_io_receive() {
    // SAFETY: The serialized loop rearms the endpoint only for an empty mailbox.
    unsafe {
        with_usb_mask(|mask| {
            if !QUEUED.get(mask) {
                ck_usb_receive(EP_HID);
            }
        })
    }
}

/// The caller retains the entire report until the controller releases IN.
pub unsafe fn ck_hid_io_send(report: *const Report, generation: u32) -> u8 {
    // SAFETY: The masked submission uses the caller's live, endpoint-owned report.
    unsafe {
        with_usb_mask(|mask| {
            u8::from(
                generation == EPOCH.get(mask)
                    && !RESET.get(mask)
                    && !report.is_null()
                    && ck_usb_submit(
                        EP_HID_IN,
                        report.cast(),
                        u16::try_from(DATA_PACKET_BYTES).unwrap(),
                        0,
                    ) == 1,
            )
        })
    }
}
