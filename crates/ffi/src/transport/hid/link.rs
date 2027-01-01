// SPDX-License-Identifier: Apache-2.0
//! Serialized HID link policy. IRQs access only the native mailbox, never this
//! state. Core execution may call progress, so no state borrow crosses a poll.
use super::{Report, Turn};
use crate::entry::Provider;
use canokey_protocol::ctaphid::{self as wire, Error};
use canokey_transport::ctaphid::{
    Execution as SharedExecution, ExecutionPolicy, Incoming, TransmissionDeadline,
};
struct CanoKey;
impl ExecutionPolicy for CanoKey {
    const MALFORMED_INIT_ERROR: Error = Error::Length;
}
type Execution = SharedExecution<CanoKey>;

#[cfg(not(all(test, not(feature = "usb-device"))))]
use super::command::{poll_report, reset_hid};
#[cfg(all(test, not(feature = "usb-device")))]
pub(crate) mod tests;
use super::io::{
    ck_hid_io_ack_reset, ck_hid_io_epoch, ck_hid_io_peek, ck_hid_io_reset_pending, ck_hid_io_send,
};
#[cfg(not(all(test, not(feature = "usb-device"))))]
use crate::sys::{ck_device_delay, ck_platform_now};
#[cfg(all(test, not(feature = "usb-device")))]
use tests::{ck_device_delay, ck_platform_now, poll_report, reset_hid};
// Separate endpoint-owned buffers: progress runs while poll borrows OUTGOING.
static mut OUTGOING: Report = [0; wire::REPORT_SIZE];
static mut CONTROL: Report = [0; wire::REPORT_SIZE];
struct Link {
    deadline: TransmissionDeadline,
    active: bool,
    transmitting: bool,
    output_dirty: bool,
    execution: Execution,
    keepalive_status: u8,
}
impl Link {
    fn discard_output(&mut self, output: &mut Report) {
        canokey_platform_api::MemoryBackend.wipe(output);
        self.output_dirty = false;
    }

    const fn new() -> Self {
        Self {
            deadline: TransmissionDeadline::new(),
            active: false,
            transmitting: false,
            output_dirty: false,
            execution: Execution::inactive(),
            // Execution begin supplies the wire status before any keepalive.
            keepalive_status: 0,
        }
    }
}

impl<P> Turn<P> {
    #[inline]
    fn link(&mut self) -> &mut Link {
        static mut LINK: Link = Link::new();
        // SAFETY: Only this foreground turn is running. Its exclusive
        // reborrow ends before any command or progress callback can enter.
        unsafe { &mut *core::ptr::addr_of_mut!(LINK) }
    }

    fn epoch(&mut self) -> u32 {
        ck_hid_io_epoch()
    }

    fn now(&mut self) -> u32 {
        // SAFETY: The serialized caller has released the link before entering the board.
        unsafe { ck_platform_now() }
    }

    fn expired(&mut self) -> bool {
        let now = self.now();
        self.link().deadline.expired(now)
    }

    fn sent(&mut self) {
        let now = self.now();
        let link = self.link();
        link.deadline.sent(now);
        link.transmitting = true;
    }

    // Share the small header scratch frame between poll and progress.
    #[inline(never)]
    fn peek_header(&mut self, epoch: u32) -> Option<(u32, u8, u16)> {
        let mut header = [0; wire::INITIAL_HEADER_BYTES];
        // SAFETY: Only the serialized foreground peeks at the IRQ mailbox.
        if !unsafe { ck_hid_io_peek(&mut header, epoch) } {
            return None;
        }
        Some((
            u32::from_be_bytes(header[..4].try_into().unwrap()),
            header[4],
            u16::from_be_bytes([header[5], header[6]]),
        ))
    }

    // The caller has observed IN idle. Only CONTROL is available to progress
    // because command processing may still be writing OUTGOING.
    unsafe fn send_control(&mut self, cid: u32, command: u8, value: u8, epoch: u32) {
        // SAFETY: The previous IN loan ended. CONTROL remains fixed after
        // submission until IN completes or hardware resets.
        let sent = unsafe {
            let report = core::ptr::addr_of_mut!(CONTROL);
            wire::header(&mut *report, cid, command, 1)[0] = value;
            ck_hid_io_send(report, epoch)
        };
        if sent == 0 {
            self.link().execution.abandon();
        } else {
            self.sent();
        }
    }
}

/// # Safety
/// Read the HID link from the serialized main loop.
pub unsafe extern "C" fn ck_hid_active() -> u8 {
    // SAFETY: The foreground caller has no outstanding link borrow.
    unsafe { Turn::<()>::enter(|turn| u8::from(turn.link().active)) }
}
#[inline(never)]
/// # Safety
/// Read the HID link from the serialized main loop.
pub unsafe extern "C" fn ck_hid_busy() -> u8 {
    // SAFETY: The foreground caller has no outstanding link borrow.
    unsafe { Turn::<()>::enter(|turn| u8::from(turn.link().active || turn.link().transmitting)) }
}
/// # Safety
/// Call on the serialized main loop without holding a live borrow of the link.
pub unsafe fn ck_hid_executing() -> u8 {
    // SAFETY: The foreground caller has no outstanding link borrow.
    unsafe { Turn::<()>::enter(|turn| u8::from(turn.link().execution.executing())) }
}
/// # Safety
/// Call on the serialized main loop during HID execution, outside a link borrow.
pub unsafe fn keepalive(waiting: bool) {
    let status = if waiting {
        wire::STATUS_UPNEEDED
    } else {
        wire::STATUS_PROCESSING
    };
    // SAFETY: Core is executing without a link borrow.
    unsafe { Turn::<()>::enter(|turn| turn.link().keepalive_status = status) }
}

/// Service exactly one owner, without entering command processing.
///
/// # Safety
/// The serialized owner has no outstanding link or CCID borrow. The slot
/// callback can answer status only and must leave the HID command untouched.
#[cfg(any(feature = "usb-device", test))]
#[cfg_attr(all(test, feature = "usb-device"), allow(dead_code))]
pub(crate) unsafe fn service_progress(slot_status: impl FnOnce()) -> Option<u8> {
    let service = |turn: &mut Turn| {
        if turn.link().execution.executing() {
            slot_status();
            Some(progress(turn))
        } else {
            foreign_progress(turn);
            None
        }
    };
    // SAFETY: The service owns a link-only turn and releases LINK before
    // answering slot status. It cannot poll or reset a command.
    unsafe { Turn::enter(service) }
}

#[cfg(any(feature = "usb-device", test))]
fn foreign_progress(turn: &mut Turn) {
    if !turn.ready() || !turn.idle() {
        return;
    }
    let epoch = turn.epoch();
    let Some((cid, command, _)) = turn.peek_header(epoch) else {
        return;
    };
    if let Some(error) = canokey_transport::ctaphid::foreign_error::<CanoKey>(cid, command) {
        // SAFETY: IN was idle and no intervening submission has occurred.
        unsafe { turn.send_control(cid, wire::ERROR, error as u8, epoch) };
    }
    turn.release_input(Some(epoch));
}

/// # Safety
/// Call on the serialized main loop with no live borrow of HID link state. Core may be executing.
pub unsafe fn ck_hid_progress() -> u8 {
    // SAFETY: Core execution has no outstanding link borrow.
    unsafe { Turn::enter(progress) }
}

#[inline]
fn progress(turn: &mut Turn) -> u8 {
    if !turn.link().execution.executing() || !turn.ready() {
        return 0;
    }
    let mut idle = turn.idle();
    if !idle && turn.link().transmitting && turn.expired() {
        turn.link().execution.abandon();
    }
    // Only the initial header is needed while crypto owns the core stack.
    let execution = &turn.link().execution;
    let (current, epoch) = (execution.cid(), execution.epoch());
    if let Some((cid, command, length)) = turn.peek_header(epoch) {
        let length = (command & wire::CMD_INIT_BIT != 0).then_some(usize::from(length));
        let consume = match turn.link().execution.receive_header(cid, command, length) {
            // CANCEL is consumed even while a keepalive owns IN.
            Incoming::Consume => {
                idle || (cid == current && command == wire::CANCEL && length == Some(0))
            }
            Incoming::Error(error) if idle => {
                // SAFETY: IN is free. Suppress further submissions this turn.
                unsafe { turn.send_control(cid, wire::ERROR, error as u8, epoch) };
                idle = false;
                true
            }
            Incoming::Error(_) | Incoming::Retain => false,
        };
        turn.release_input(consume.then_some(epoch));
    }
    let execution = &turn.link().execution;
    if execution.cancelled() || execution.abandoned() {
        return 0;
    }
    if idle {
        let now = turn.now();
        if turn.link().execution.keepalive_due(now) {
            let status = turn.link().keepalive_status;
            // SAFETY: No error reply was submitted and IN is still free.
            unsafe { turn.send_control(current, wire::KEEPALIVE, status, epoch) };
            let sent = turn.now();
            turn.link().execution.keepalive_sent(sent);
        }
    }
    u8::from(!turn.link().execution.abandoned())
}

impl Turn {
    // Begin and drain the control transfer on one link-only turn. No LINK
    // borrow is held while Core runs and can invoke nested progress.
    pub(super) fn executing<R>(&mut self, cid: u32, run: impl FnOnce() -> R) -> R {
        self.begin_execution(cid);
        let result = run();
        self.end_execution();
        result
    }

    fn begin_execution(&mut self, cid: u32) {
        let execution = Execution::new(cid, self.epoch(), self.now());
        let link = self.link();
        link.execution = execution;
        link.active = true;
        link.keepalive_status = wire::STATUS_PROCESSING;
    }

    fn end_execution(&mut self) {
        while ck_hid_io_reset_pending() == 0 && !self.idle() {
            if self.expired() {
                self.link().execution.abandon();
                break;
            }
            // SAFETY: The foreground may wait with no live borrow of the link.
            unsafe { ck_device_delay(1) };
        }
        self.link().execution.end();
    }
}

impl<P: Provider> Turn<P> {
    // Only the installed Provider's foreground turn can reset command
    // processing. Reacquire LINK after the adapter and its callbacks return.
    fn reset_command(&mut self) -> &mut Link {
        reset_hid(self);
        self.link()
    }

    #[cfg(feature = "usb-webusb")]
    fn admitted(&mut self) -> bool {
        if self.link().active || !crate::transport::webusb::block_competitor() {
            return true;
        }
        if !self.ready() || !self.idle() {
            return true;
        }
        let epoch = self.epoch();
        let Some((cid, command, length)) = self.peek_header(epoch) else {
            return true;
        };
        // Idle control commands leave the foreign context intact.
        if matches!(command, wire::INIT | wire::CANCEL | wire::MSG)
            || canokey_core::runtime::ctaphid::preserves_context(command, usize::from(length))
        {
            return true;
        }
        let requested = !matches!(cid, 0 | wire::BROADCAST)
            && matches!(command, wire::PING | wire::CBOR | wire::WINK);
        requested && crate::transport::webusb::can_borrow()
    }
}

/// Main-loop cleanup only; never dispatch a queued report during enumeration.
#[cfg(feature = "usb-device")]
pub(crate) unsafe fn service_reset<P: Provider>() {
    // SAFETY: The caller owns the installed Provider outside a Core borrow.
    unsafe { Turn::<P>::enter(reset) }
}

fn reset<P: Provider>(turn: &mut Turn<P>) {
    if ck_hid_io_reset_pending() == 0 {
        return;
    }
    let generation = ck_hid_io_epoch();
    *turn.reset_command() = Link::new();
    // SAFETY: Hardware released both reports. Wipe before acknowledging this epoch.
    unsafe {
        canokey_platform_api::MemoryBackend.wipe(&mut *core::ptr::addr_of_mut!(OUTGOING));
        ck_hid_io_ack_reset(generation);
    }
}

#[inline(never)]
/// # Safety
/// Use the installed Provider on the serialized main loop, outside any existing Core borrow.
pub unsafe fn poll<P: Provider>() -> u8 {
    // SAFETY: No command or link borrow is live. Nested progress enters
    // only during calls made with this turn's link borrow released.
    unsafe { Turn::<P>::enter(poll_link) }
}

#[inline(always)]
fn poll_link<P: Provider>(turn: &mut Turn<P>) -> u8 {
    #[cfg(feature = "nfc")]
    if crate::transport::nfc::is_nfc() != 0 {
        return 0;
    }
    reset(turn);
    #[cfg(feature = "usb-webusb")]
    if !turn.admitted() {
        return 0;
    }
    if !turn.ready() {
        return 0;
    }
    if !turn.idle() {
        if turn.link().transmitting && turn.expired() {
            // A timeout abandons the transaction but cannot release the IN loan.
            let link = turn.reset_command();
            link.active = false;
            link.transmitting = false;
        }
        return 0;
    }
    turn.link().transmitting = false;
    // SAFETY: IN has released OUTGOING. Nested progress uses only CONTROL.
    let output = unsafe { &mut *core::ptr::addr_of_mut!(OUTGOING) };
    if turn.link().output_dirty {
        turn.link().discard_output(output);
    }
    let generation = turn.epoch();
    let mut report = [0; wire::REPORT_SIZE];
    let mut received = 0;
    let has_input = turn.take_input(&mut report, &mut received, generation);
    let now = turn.now();
    // Reborrow the whole turn so the command cannot overlap a LINK loan.
    let result = poll_report(turn, has_input.then_some(&report), received, now, output);
    if has_input {
        canokey_platform_api::MemoryBackend.wipe(&mut report);
    }
    let produced = result & 1 != 0;
    turn.link().output_dirty = produced;
    // A reset during the command invalidates the response.
    if generation != turn.epoch() {
        return 0;
    }
    if turn.link().execution.abandoned() {
        let link = turn.link();
        link.discard_output(output);
        link.execution.clear_abandonment();
        link.active = false;
        link.transmitting = false;
        // Drop the suppressed response before processing the queued INIT.
        turn.reset_command();
        return 0;
    }
    turn.link().active = result & 2 != 0;
    if produced {
        // The command's output borrow has ended. Submit directly from the
        // static allocation so IN never retains a temporary reborrow.
        let packet = core::ptr::addr_of_mut!(OUTGOING);
        // SAFETY: OUTGOING remains fixed through completion or hardware reset.
        if unsafe { ck_hid_io_send(packet, generation) } == 0 {
            // SAFETY: A failed submission transferred no loan to the endpoint.
            turn.link().discard_output(unsafe { &mut *packet });
            *turn.reset_command() = Link::new();
            return 0;
        }
        turn.sent();
    }
    turn.release_input(None);
    0
}
