// SPDX-License-Identifier: Apache-2.0
//! USB IRQ report mailbox and reset epochs, disjoint from CTAPHID execution.
#[cfg(all(test, not(feature = "usb-device")))]
use super::link::tests::ck_platform_now;
use super::{Report, Turn};
#[cfg(not(all(test, not(feature = "usb-device"))))]
use crate::sys::ck_platform_now;
use crate::transport::lock::UsbMask;
use crate::transport::usb_io::{ck_usb_configured, ck_usb_receive, ck_usb_submit, ck_usb_tx_idle};
use crate::transport::{usb_locked, with_usb_mask};
use canokey_protocol::usb::*;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering::Relaxed};

static mut INCOMING: Report = [0; DATA_PACKET_BYTES];
static QUEUED: AtomicBool = AtomicBool::new(false);
static RESET: AtomicBool = AtomicBool::new(false);
static EPOCH: AtomicU32 = AtomicU32::new(0);
static RECEIVED: AtomicU32 = AtomicU32::new(0);

// Only these operations touch INCOMING. None borrows the report across a
// controller call, even when a nested USB mask is acquired during reset.
fn copy_input(_mask: &UsbMask, report: &mut [u8], generation: u32) -> bool {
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

/// A hint for the producer. The masked enqueue checks the mailbox again.
pub fn rx_can_accept() -> u8 {
    u8::from(!QUEUED.load(Relaxed))
}

/// # Safety
/// The serialized USB IRQ producer supplies a full readable HID report distinct
/// from the mailbox, or a null pointer to reject the event.
pub unsafe fn out_event(data: *const u8) -> u8 {
    usb_locked(|| {
        if QUEUED.load(Relaxed) || data.is_null() {
            return 0;
        }
        // SAFETY: The IRQ supplies a complete report disjoint from the masked mailbox.
        unsafe {
            data.cast::<Report>()
                .copy_to_nonoverlapping(core::ptr::addr_of_mut!(INCOMING), 1);
            RECEIVED.store(ck_platform_now(), Relaxed);
        }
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

pub unsafe fn ck_hid_io_ack_reset(generation: u32) {
    usb_locked(|| {
        if ck_hid_io_epoch() == generation {
            RESET.store(false, Relaxed);
        }
    });
}

pub unsafe fn ck_hid_io_peek(report: &mut [u8], generation: u32) -> bool {
    // SAFETY: Only the serialized loop inspects the mailbox.
    unsafe { with_usb_mask(|mask| copy_input(mask, report, generation)) }
}

pub unsafe fn ck_hid_io_consume(generation: u32) {
    let consume = |mask: &UsbMask| {
        if generation == EPOCH.load(Relaxed) {
            discard_input(mask);
        }
    };
    // SAFETY: The serialized loop consumes only the observed generation.
    unsafe { with_usb_mask(consume) }
}

// Progress may inspect, consume or rearm the mailbox. Only a command turn
// takes a complete report into the foreground's private snapshot.
impl<P> Turn<P> {
    #[inline(always)]
    pub(super) fn ready(&mut self) -> bool {
        // SAFETY: The foreground reads the reset flag before querying the masked endpoint.
        ck_hid_io_reset_pending() == 0 && usb_locked(|| unsafe { ck_usb_configured() != 0 })
    }

    pub(super) fn idle(&mut self) -> bool {
        // SAFETY: The foreground observes endpoint readiness under the USB mask.
        usb_locked(|| unsafe { ck_usb_tx_idle(EP_HID_IN) != 0 })
    }

    #[inline(always)]
    pub(super) fn release_input(&mut self, consume: Option<u32>) {
        if let Some(epoch) = consume {
            // SAFETY: The foreground consumes only its observed generation.
            unsafe { ck_hid_io_consume(epoch) };
        }
        usb_locked(|| {
            if !QUEUED.load(Relaxed) {
                // SAFETY: The serialized loop rearms only an empty mailbox.
                unsafe { ck_usb_receive(EP_HID) };
            }
        });
    }
}

impl<P: crate::entry::Provider> Turn<P> {
    pub(super) fn take_input(
        &mut self,
        report: &mut Report,
        tick: &mut u32,
        generation: u32,
    ) -> bool {
        // SAFETY: Snapshot, wipe and release the same report before another IRQ can enqueue one.
        unsafe {
            with_usb_mask(|mask| {
                if !copy_input(mask, report, generation) {
                    return false;
                }
                *tick = RECEIVED.load(Relaxed);
                discard_input(mask);
                ck_usb_receive(EP_HID);
                true
            })
        }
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
