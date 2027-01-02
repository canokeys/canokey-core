// SPDX-License-Identifier: Apache-2.0
//! IRQ mailbox and timed CCID extension lease, disjoint from Core execution.
#[cfg(all(feature = "device-runtime", not(test)))]
use crate::runtime::timer::ck_timer_set_timeout;
#[cfg(all(test, feature = "usb-device"))]
use crate::transport::usb::tests::ck_timer_set_timeout;
#[cfg(not(all(test, not(feature = "usb-device"))))]
pub(super) use crate::transport::usb_io::now;
#[cfg(not(all(test, not(feature = "usb-device"))))]
use crate::transport::usb_io::{
    ck_usb_configured, ck_usb_receive, ck_usb_submit, ck_usb_tx_idle, tx_idle,
};
#[cfg(all(test, not(feature = "usb-device")))]
pub(crate) mod tests;
use crate::transport::{lock::UsbMask, usb_locked, with_usb_mask};
use canokey_protocol::ccid::HEADER;
use canokey_protocol::usb::*;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU32, Ordering::Relaxed};
#[cfg(all(test, not(feature = "usb-device")))]
pub(super) use tests::now;
#[cfg(all(test, not(feature = "usb-device")))]
use tests::{
    ck_timer_set_timeout, ck_usb_configured, ck_usb_receive, ck_usb_submit, ck_usb_tx_idle, tx_idle,
};
#[cfg(all(not(feature = "device-runtime"), not(test)))]
unsafe extern "C" {
    fn ck_timer_set_timeout(callback: Option<unsafe extern "C" fn()>, milliseconds: u16);
}
static mut RX: [u8; DATA_PACKET_BYTES] = [0; DATA_PACKET_BYTES];
static mut REPEAT: [u8; HEADER] = [0; HEADER];
// Only scalar snapshots may escape the mask. The USB mask, not the
// ordering of atomic loads, protects packet bytes and compound transitions.
static GENERATION: AtomicU32 = AtomicU32::new(0);
static RX_TICK: AtomicU32 = AtomicU32::new(0);
static REPEAT_GENERATION: AtomicU32 = AtomicU32::new(0);
static QUEUED: AtomicU8 = AtomicU8::new(0);
static REPEATING: AtomicBool = AtomicBool::new(false);
// All 256 sequence numbers are valid. Only the matching bulk reply
// consumes a control ABORT, under the same mask as its IN submission.
const NO_ABORT: u16 = 0x100;
static ABORT_SEQUENCE: AtomicU16 = AtomicU16::new(NO_ABORT);

#[cfg(feature = "usb-device")]
pub(in crate::transport) fn abort(sequence: u8) {
    ABORT_SEQUENCE.store(u16::from(sequence), Relaxed);
}
fn abort_sequence() -> Option<u8> {
    u8::try_from(ABORT_SEQUENCE.load(Relaxed)).ok()
}
// Reset clears ABORT, so check the generation last. Either event
// invalidates an outstanding dispatch before it enters the backend.
#[inline(never)]
pub(in crate::transport) fn cancelled(generation: u32) -> bool {
    abort_sequence().is_some() || generation != ck_ccid_io_generation()
}
fn clear_abort() {
    ABORT_SEQUENCE.store(NO_ABORT, Relaxed);
}

static REPEAT_INTERVAL: AtomicU16 = AtomicU16::new(0);

// Never loan RX across a callback or the FIFO rearm. The mask can nest, so
// these operations copy or erase bytes and do not expose a buffer reference.
fn discard_rx(_mask: &UsbMask) {
    // SAFETY: The mask excludes producers. Every read ends before discard.
    let rx = unsafe { &mut *core::ptr::addr_of_mut!(RX) };
    canokey_platform_api::MemoryBackend.wipe(rx);
    QUEUED.store(0, Relaxed);
}

pub fn ck_ccid_io_generation() -> u32 {
    GENERATION.load(Relaxed)
}
pub fn ck_ccid_io_pending() -> u8 {
    u8::from(QUEUED.load(Relaxed) != 0)
}
pub(super) fn idle() -> bool {
    tx_idle(EP_CCID_IN)
}

// The extension can run only while the last arm still owns this epoch.
// Keep the check, FIFO write and reschedule under one uninterrupted mask.
fn with_live_extension(run: impl FnOnce()) -> bool {
    usb_locked(|| {
        if !REPEATING.load(Relaxed)
            || cancelled(REPEAT_GENERATION.load(Relaxed))
            // SAFETY: Configuration is sampled under the controller mask.
            || unsafe { ck_usb_configured() == 0 }
        {
            return false;
        }
        run();
        true
    })
}

#[cfg(any(test, feature = "usb-device"))]
pub(in crate::transport) fn live() -> bool {
    with_live_extension(|| {})
}

unsafe extern "C" fn repeat_tick() {
    with_live_extension(|| {
        // SAFETY: Only arm can replace REPEAT and only when IN is idle.
        unsafe {
            ck_usb_submit(
                EP_CCID_IN,
                core::ptr::addr_of!(REPEAT).cast(),
                u16::try_from(HEADER).unwrap(),
                0,
            );
            ck_timer_set_timeout(Some(repeat_tick), REPEAT_INTERVAL.load(Relaxed));
        }
    });
}

// A stale poll cannot change a new command's timer, ABORT or IN cursor.
fn if_current<T>(epoch: u32, run: impl FnOnce() -> T) -> Option<T> {
    usb_locked(|| (epoch == ck_ccid_io_generation()).then(run))
}

/// Consume the static output loan. The endpoint can retain its cursor until
/// completion or reset. Return true if ABORT replaced a committed APDU reply.
#[inline(always)]
pub(super) fn submit_reply(
    generation: u32,
    transport: &mut super::Transport,
    output: &'static mut [u8],
) -> bool {
    if_current(generation, || {
        let abort = abort_sequence();
        let paired = abort.is_some_and(|seq| transport.apply_abort(seq, output));
        let Some(reply) = transport.reply(output) else {
            return false;
        };
        let n = u16::try_from(reply.len()).unwrap();
        let zlp = u8::from(reply.len().is_multiple_of(DATA_PACKET_BYTES));
        // SAFETY: The static buffer outlives IN. Marking it submitted before
        // unmasking prevents the receiver from borrowing it again in flight.
        if unsafe { ck_usb_submit(EP_CCID_IN, reply.as_ptr(), n, zlp) } == 1 {
            transport.submitted();
            if paired {
                clear_abort();
            }
            return abort.is_some() && transport.apdu_in_flight();
        }
        false
    })
    .unwrap_or(false)
}

pub unsafe fn ck_ccid_io_arm(epoch: u32, bytes: &[u8; HEADER], interval: u16) {
    if_current(epoch, || {
        // SAFETY: The mask keeps the endpoint state stable until publication.
        if unsafe { ck_usb_tx_idle(EP_CCID_IN) } == 0 || interval == 0 {
            return;
        }
        // SAFETY: No endpoint owns the old extension and the timer is masked.
        unsafe { REPEAT = *bytes };
        REPEAT_INTERVAL.store(interval, Relaxed);
        REPEAT_GENERATION.store(epoch, Relaxed);
        REPEATING.store(true, Relaxed);
        // SAFETY: Publish the complete extension before scheduling the timer.
        unsafe { ck_timer_set_timeout(Some(repeat_tick), interval) };
    });
}
#[inline(always)]
fn cancel_timer(_mask: &UsbMask) {
    if REPEATING.load(Relaxed) {
        // SAFETY: The mask serializes cancellation with repeat_tick.
        unsafe { ck_timer_set_timeout(None, 0) };
    }
}
pub unsafe fn ck_ccid_io_disarm() {
    let disarm = |mask: &UsbMask| {
        cancel_timer(mask);
        REPEATING.store(false, Relaxed);
    };
    // SAFETY: The foreground owns this extension timer.
    unsafe { with_usb_mask(disarm) };
}
// Fed by the USB device glue and by the standalone CCID transport tests.
#[cfg(any(test, feature = "usb-device"))]
pub unsafe fn ck_ccid_packet_reset() {
    let reset = |mask: &UsbMask| {
        cancel_timer(mask);
        GENERATION.store(ck_ccid_io_generation().wrapping_add(1), Relaxed);
        discard_rx(mask);
        clear_abort();
        REPEATING.store(false, Relaxed);
    };
    // SAFETY: Reset owns the stopped endpoint and invalidates its mailbox.
    unsafe { with_usb_mask(reset) };
}
#[cfg(any(test, feature = "usb-device"))]
/// # Safety
/// Only the serialized USB producer may publish to this mailbox. The packet
/// must be disjoint from RX and remain valid until the copy finishes.
pub unsafe fn ck_ccid_packet_out(packet: &[u8]) -> u8 {
    if packet.is_empty() {
        return 1;
    }
    usb_locked(|| {
        if ck_ccid_io_pending() != 0 || packet.len() > DATA_PACKET_BYTES {
            return 0;
        }
        // SAFETY: The masked producer owns the empty mailbox until publication.
        let rx = unsafe { &mut *core::ptr::addr_of_mut!(RX) };
        rx[..packet.len()].copy_from_slice(packet);
        RX_TICK.store(now(), Relaxed);
        QUEUED.store(u8::try_from(packet.len()).unwrap(), Relaxed);
        0
    })
}

// A closed set of copy operations prevents callbacks or reentry while RX
// is borrowed. HID progress may only consume a complete bodyless slot poll.
enum Receive<'a> {
    Packet(&'a mut [u8; DATA_PACKET_BYTES], &'a mut u32),
    #[cfg(any(
        all(feature = "usb-device", feature = "usb-hid"),
        all(test, not(feature = "usb-device"))
    ))]
    Presence(&'a mut [u8; HEADER]),
}

// Each masked copy has a fixed destination. Specialize it before the
// controller lock so HID progress never carries the full packet buffer.
#[inline(always)]
fn take_rx(mask: &UsbMask, epoch: u32, dest: Receive<'_>) -> Option<usize> {
    #[cfg(feature = "usb-device")]
    if crate::transport::usb::global_reset_pending() {
        return None;
    }
    if epoch != ck_ccid_io_generation() {
        return None;
    }
    let n = usize::from(QUEUED.load(Relaxed));
    // SAFETY: The producer cannot modify RX until the masked copy ends.
    let rx = unsafe { &*core::ptr::addr_of!(RX) };
    match dest {
        Receive::Packet(output, tick) => {
            if n == 0 {
                return Some(0);
            }
            output[..n].copy_from_slice(&rx[..n]);
            *tick = RX_TICK.load(Relaxed);
        }
        #[cfg(any(
            all(feature = "usb-device", feature = "usb-hid"),
            all(test, not(feature = "usb-device"))
        ))]
        Receive::Presence(output) => {
            if n != HEADER || rx[0] != canokey_protocol::ccid::SLOT_STATUS || rx[1..5] != [0; 4] {
                return None;
            }
            output.copy_from_slice(&rx[..HEADER]);
        }
    }
    discard_rx(mask);
    // SAFETY: No RX borrow remains when rearming the empty mailbox.
    unsafe { ck_usb_receive(EP_CCID) };
    Some(n)
}

/// None means the epoch expired. A live empty mailbox yields Some(0).
pub unsafe fn ck_ccid_io_take(
    epoch: u32,
    output: &mut [u8; DATA_PACKET_BYTES],
    tick: &mut u32,
) -> Option<usize> {
    // SAFETY: Only the serialized foreground consumes controller packets.
    unsafe { with_usb_mask(|mask| take_rx(mask, epoch, Receive::Packet(output, tick))) }
}

#[cfg(any(
    all(feature = "usb-device", feature = "usb-hid"),
    all(test, not(feature = "usb-device"))
))]
#[cfg_attr(test, allow(dead_code))]
pub(super) unsafe fn take_presence(epoch: u32, output: &mut [u8; HEADER]) -> bool {
    // SAFETY: HID progress has the sole foreground claim on the mailbox.
    unsafe { with_usb_mask(|mask| take_rx(mask, epoch, Receive::Presence(output))) }.is_some()
}
