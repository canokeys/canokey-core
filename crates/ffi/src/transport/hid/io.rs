// SPDX-License-Identifier: Apache-2.0
//! USB IRQ report mailbox and reset epochs, disjoint from CTAPHID execution.
use super::{Report, Turn};
use crate::transport::lock::UsbMask;
use crate::transport::usb_io::{self, ck_usb_receive, ck_usb_submit};
use crate::transport::{usb_locked, with_usb_mask};
use canokey_protocol::ctaphid as wire;
use canokey_protocol::usb::*;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering::Relaxed};

static mut INCOMING: Report = [0; DATA_PACKET_BYTES];
static QUEUED: AtomicBool = AtomicBool::new(false);
static RESET: AtomicBool = AtomicBool::new(false);
static EPOCH: AtomicU32 = AtomicU32::new(0);
static RECEIVED: AtomicU32 = AtomicU32::new(0);

// Only these operations touch INCOMING. None borrows the report across a
// controller call, even when a nested USB mask is acquired during reset.
pub(in crate::transport) fn copy_input(
    _mask: &UsbMask,
    report: &mut [u8],
    generation: u32,
) -> bool {
    #[cfg(feature = "usb-device")]
    if super::super::usb::global_reset_pending() {
        return false;
    }
    if generation != EPOCH.load(Relaxed)
        || !QUEUED.load(Relaxed)
        || report.len() > DATA_PACKET_BYTES
    {
        return false;
    }
    // SAFETY: The mask excludes IRQ replacement. No reference leaves the copy.
    report.copy_from_slice(unsafe { &INCOMING[..report.len()] });
    true
}

fn discard_input(_mask: &UsbMask) {
    // SAFETY: The masked wipe has no callbacks and no report borrow survives it.
    canokey_platform_api::MemoryBackend.wipe(unsafe { &mut *core::ptr::addr_of_mut!(INCOMING) });
    QUEUED.store(false, Relaxed);
}

pub(in crate::transport) fn consume_input(mask: &UsbMask, epoch: u32) {
    if epoch == ck_hid_io_epoch() {
        discard_input(mask);
    }
}

/// A hint for the producer. The masked enqueue checks the mailbox again.
pub fn rx_can_accept() -> u8 {
    u8::from(!QUEUED.load(Relaxed))
}

/// # Safety
/// The serialized USB IRQ producer supplies a full readable HID report distinct
/// from the mailbox, or a null pointer to reject the event.
pub unsafe fn out_event(data: *const u8) -> u8 {
    // SAFETY: Non-null input contains one complete initialized report.
    let Some(report) = (unsafe { data.cast::<Report>().as_ref() }) else {
        return 0;
    };
    enqueue(report)
}

// Only IRQ delivery and the serialized external producer can publish a
// report. Do not retain the input or a mailbox loan across the clock read.
pub(in crate::transport) fn enqueue(report: &Report) -> u8 {
    usb_locked(|| {
        if QUEUED.load(Relaxed) {
            return 0;
        }
        // SAFETY: The mask excludes IRQ replacement. The packet is a
        // separate fixed-size value and the private mailbox is empty.
        unsafe { INCOMING = *report };
        RECEIVED.store(usb_io::now(), Relaxed);
        QUEUED.store(true, Relaxed);
        1
    })
}

/// # Safety
/// Serialize endpoint reset with the USB IRQ producer, after discarding any stale hardware transfer.
pub unsafe fn ck_hid_packet_reset() {
    let reset = |mask: &UsbMask| {
        EPOCH.store(EPOCH.load(Relaxed).wrapping_add(1), Relaxed);
        RESET.store(true, Relaxed);
        discard_input(mask);
    };
    // SAFETY: Reset runs on the serialized controller context.
    unsafe { with_usb_mask(reset) }
}

pub fn ck_hid_io_epoch() -> u32 {
    EPOCH.load(Relaxed)
}

pub fn ck_hid_io_reset_pending() -> u8 {
    u8::from(RESET.load(Relaxed))
}

pub fn ck_hid_io_ack_reset(generation: u32) {
    usb_locked(|| {
        if ck_hid_io_epoch() == generation {
            RESET.store(false, Relaxed);
        }
    });
}

// Share the small header scratch frame between poll and progress.
#[inline(never)]
pub(super) fn peek_header(epoch: u32) -> Option<(u32, u8, u16)> {
    let mut header = [0; wire::INITIAL_HEADER_BYTES];
    // SAFETY: Only a foreground turn calls this shared snapshot.
    if !unsafe { with_usb_mask(|mask| copy_input(mask, &mut header, epoch)) } {
        return None;
    }
    Some((
        u32::from_be_bytes(header[..4].try_into().unwrap()),
        header[4],
        u16::from_be_bytes([header[5], header[6]]),
    ))
}

// Progress may inspect, consume or rearm the mailbox. Only a command turn
// takes a complete report into the foreground's private snapshot.
impl<P> Turn<P> {
    #[inline(always)]
    pub(super) fn ready(&mut self) -> bool {
        ck_hid_io_reset_pending() == 0 && usb_io::configured()
    }

    pub(super) fn idle(&mut self) -> bool {
        usb_io::tx_idle(EP_HID_IN)
    }

    #[inline(always)]
    pub(super) fn release_input(&mut self, consume: Option<u32>) {
        let release = |mask: &UsbMask| {
            if let Some(epoch) = consume {
                consume_input(mask, epoch);
            }
            if !QUEUED.load(Relaxed) {
                // SAFETY: The serialized loop rearms only an empty mailbox.
                unsafe { ck_usb_receive(EP_HID) };
            }
        };
        // SAFETY: The foreground validates, releases and rearms under one mask.
        unsafe { with_usb_mask(release) };
    }
}

impl<P: crate::entry::Provider> Turn<P> {
    pub(super) fn take_input(
        &mut self,
        report: &mut Report,
        tick: &mut u32,
        generation: u32,
    ) -> bool {
        let take = |mask: &UsbMask| {
            if !copy_input(mask, report, generation) {
                return false;
            }
            *tick = RECEIVED.load(Relaxed);
            discard_input(mask);
            // SAFETY: OUT is empty and the mask still excludes replacement.
            unsafe { ck_usb_receive(EP_HID) };
            true
        };
        // SAFETY: The command turn owns the foreground mailbox consumer.
        unsafe { with_usb_mask(take) }
    }
}

/// The caller retains the entire report until the controller releases IN.
pub unsafe fn ck_hid_io_send(report: *const Report, generation: u32) -> u8 {
    usb_locked(|| {
        if generation != ck_hid_io_epoch() || RESET.load(Relaxed) || report.is_null() {
            return 0;
        }
        let len = u16::try_from(DATA_PACKET_BYTES).unwrap();
        // SAFETY: The generation is current and the caller retains the report.
        u8::from(unsafe { ck_usb_submit(EP_HID_IN, report.cast(), len, 0) } == 1)
    })
}
