// SPDX-License-Identifier: Apache-2.0
//! EP0/main-loop handoff. All state access is IRQ-masked; Core runs unmasked
//! with no live borrow of WEBUSB. The existing CCID response allocation is also
//! the WebUSB RX/TX allocation, exclusively leased by main-loop admission.
//! Core sees a command only after complete RX, preserving an earlier response
//! source or command chain when a new SETUP aborts a partial control transfer.
//! A single 16-byte FIFO mailbox holds a data-stage OUT packet received after
//! SETUP admission but before the main loop accepts the command.
use crate::entry::Provider;
use crate::entry::engine::Foreground;
#[cfg(not(test))]
use crate::entry::engine::can_preempt;
#[cfg(not(test))]
use crate::transport::ccid::ck_ccid_idle;
#[cfg(all(not(test), feature = "usb-hid"))]
use crate::transport::hid::link::ck_hid_busy;
#[cfg(all(test, feature = "usb-hid"))]
use crate::transport::usb::tests::ck_hid_busy;
#[cfg(test)]
use crate::transport::usb::tests::{can_preempt, ck_ccid_idle};
use crate::transport::usb::{Bus, enter};
use crate::transport::usb_locked;
use canokey_core::runtime::owners::OWNER_WEBUSB;
use canokey_core::runtime::webusb::{RESPONSE_LIMIT, Request, STATUS_PROCESSING, Transport};
use canokey_protocol::usb::{EP0_PACKET_BYTES, Setup};
// A malformed first command owns the error reply but cannot replace the card.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CardSession {
    Idle,
    Reserved,
    Committed,
}

// Shared by EP0 IRQ and the main loop under the USB mask. Core runs with the
// mask released and without a borrow of this structure.
struct WebUsbState {
    transport: Transport,
    waiting: bool,
    // IRQ publishes the packet and the main loop consumes it. Zero is empty.
    packet: [u8; EP0_PACKET_BYTES],
    packet_length: u8,
    // IRQ may schedule cleanup. Only the main loop performs it.
    cleanup: bool,
    clear_input: bool,
    // Completed IN bytes may yield immediately. The next foreground
    // service or CCID takeover must erase them before reusing the buffer.
    clear_reply: bool,
    session: CardSession,
    // A CCID header reserves RX until completion, timeout or reset.
    ccid_waiting: bool,
}

static mut WEBUSB: WebUsbState = WebUsbState {
    transport: Transport::new(),
    waiting: false,
    packet: [0; EP0_PACKET_BYTES],
    packet_length: 0,
    cleanup: false,
    clear_input: false,
    clear_reply: false,
    session: CardSession::Idle,
    ccid_waiting: false,
};
type Shared = [u8; crate::transport::ccid::SHARED_IO_BYTES];

pub enum Action {
    Receive,
    Send(usize),
    Status(u8),
    Reject,
}

enum Packet {
    None,
    Complete,
    Reject,
    Copy(usize),
}

impl WebUsbState {
    fn discard_packet(&mut self) {
        canokey_platform_api::MemoryBackend.wipe(&mut self.packet);
        self.packet_length = 0;
    }

    #[inline(always)]
    fn release(&mut self) {
        self.session = CardSession::Idle;
        self.transport.reset();
    }

    fn invalidate(&mut self, deferred: bool) {
        // A reset can interrupt unrelated Core work. Only the foreground may
        // clear shared bytes and reset the applet session.
        self.cleanup |= deferred
            || self.session != CardSession::Idle
            || (!self.waiting && self.transport.busy());
        self.clear_input |= self.session != CardSession::Idle;
        self.waiting = false;
        self.discard_packet();
        // Keep the visible status until lifecycle cleanup, but cancel a live
        // execution immediately so its result cannot be published.
        if !deferred || self.transport.execution_live().is_some() {
            self.transport.reset();
        }
    }

    fn abort_control(&mut self) {
        use canokey_core::runtime::webusb::{STATUS_RECEIVING, STATUS_SENDING};
        if self.waiting || matches!(self.transport.status(), STATUS_SENDING | STATUS_RECEIVING) {
            self.cancel_transfer();
        }
    }

    fn cancel_transfer(&mut self) {
        // A superseding SETUP cancels just the byte transfer. An earlier
        // SELECT/PIN or retained command/response chain stays valid.
        self.clear_input |= self.session != CardSession::Idle && !self.waiting;
        if self.session == CardSession::Reserved {
            self.session = CardSession::Idle;
        }
        self.waiting = false;
        self.discard_packet();
        self.transport.reset();
    }

    fn setup(&mut self, setup: Setup, interface: u8, usb_ready: bool, now: u32) -> Option<Action> {
        self.transport.keepalive(now);
        // Configuration can precede serialized cleanup. Keep status available.
        let ready = usb_ready && !self.cleanup;
        Some(match Request::decode(setup, interface)? {
            Request::Command(length)
                if !self.ccid_waiting && self.transport.command(length, now, ready) =>
            {
                self.waiting = true;
                Action::Receive
            }
            Request::Response(length) if ready => self
                .transport
                .response(length, now)
                .map_or(Action::Reject, Action::Send),
            Request::Status => Action::Status(self.transport.status()),
            _ => Action::Reject,
        })
    }

    fn apdu_reserved(&self) -> bool {
        self.cleanup
            || self.clear_input
            || self.session != CardSession::Idle
            || self.transport.busy()
    }

    #[cfg(any(feature = "ctap", test))]
    fn reserved(&self) -> bool {
        self.ccid_waiting || self.apdu_reserved()
    }

    fn can_yield(&self) -> bool {
        !self.cleanup
            && !self.clear_input
            && !self.waiting
            && self.session != CardSession::Idle
            && self.transport.completed_transaction()
    }

    fn take_cleanup(&mut self) -> (bool, bool) {
        let cleanup = core::mem::take(&mut self.cleanup);
        if cleanup {
            self.release();
        }
        let clear = core::mem::take(&mut self.clear_input) | core::mem::take(&mut self.clear_reply);
        (cleanup, clear)
    }

    fn receive(&mut self, admission: Option<bool>, now: u32) -> Packet {
        if let Some(admitted) = admission {
            self.waiting = false;
            if !admitted {
                self.discard_packet();
                self.transport.reset();
                return Packet::Reject;
            }
            if self.session == CardSession::Idle {
                self.session = CardSession::Reserved;
            }
        }
        if self.session == CardSession::Idle {
            return Packet::None;
        }
        if self.packet_length == 0 {
            return if admission == Some(true) && self.transport.status() == STATUS_PROCESSING {
                Packet::Complete
            } else {
                Packet::None
            };
        }
        match self.transport.receive(usize::from(self.packet_length), now) {
            Some(offset) => Packet::Copy(offset),
            None => {
                self.cancel_transfer();
                Packet::Reject
            }
        }
    }

    fn copy_packet(&mut self, buffer: &mut Shared, offset: usize) -> bool {
        let n = usize::from(self.packet_length);
        buffer[offset..offset + n].copy_from_slice(&self.packet[..n]);
        self.discard_packet();
        self.transport.status() == STATUS_PROCESSING
    }

    // Keep admission temporaries off the stack during the subsequent Core call.
    #[inline(never)]
    fn command(&mut self) -> Option<(usize, bool)> {
        if self.session == CardSession::Idle {
            return None;
        }
        let length = self.transport.execute()?;
        Some((length, self.session == CardSession::Reserved))
    }

    fn publish(&mut self, n: usize, now: u32) {
        if !self.transport.finish(n, now) {
            self.cleanup = true;
            self.clear_input = true;
        }
    }
}

impl Bus {
    #[inline]
    fn web(&mut self) -> &mut WebUsbState {
        // SAFETY: Only masked controller entries construct Bus. Its exclusive
        // reborrow must end before another controller action or nested entry.
        unsafe { &mut *core::ptr::addr_of_mut!(WEBUSB) }
    }

    fn web_now(&self) -> u32 {
        // Borrowing Bus excludes a live mutable mailbox loan during the call.
        crate::transport::usb_io::now()
    }

    pub(super) fn web_reset(&mut self, deferred: bool) {
        self.web().invalidate(deferred);
    }

    pub(super) fn web_abort_control(&mut self) {
        self.web().abort_control();
    }

    pub(super) fn web_cancel_command(&mut self) {
        self.web().cancel_transfer();
    }

    pub(super) fn web_request(
        &mut self,
        s: Setup,
        interface: u8,
        usb_ready: bool,
    ) -> Option<Action> {
        let now = self.web_now();
        self.web().setup(s, interface, usb_ready, now)
    }

    pub(super) fn web_queue_packet(&mut self, packet: &[u8]) -> bool {
        let state = self.web();
        if !(1..=EP0_PACKET_BYTES).contains(&packet.len()) || state.packet_length != 0 {
            return false;
        }
        state.packet[..packet.len()].copy_from_slice(packet);
        state.packet_length = u8::try_from(packet.len()).unwrap();
        true
    }

    /// EP0 has released the final packet, including a truncated response.
    /// Keep the shared allocation reserved for foreground erasure. Wiping
    /// the entire allocation inside the IN IRQ delays status OUT handling
    /// until the next SETUP may already be in the CIU FIFO.
    pub(super) fn web_completed(&mut self) {
        self.web().clear_reply = true;
        let now = self.web_now();
        self.web().transport.completed(now);
    }

    #[inline(always)]
    fn web_flags(&mut self) -> Flags {
        let s = self.web();
        Flags {
            #[cfg(any(feature = "ctap", test))]
            reserved: s.reserved(),
            #[cfg(any(feature = "ctap", test))]
            can_yield: s.can_yield(),
            execution: s.transport.execution_live().map(|live| live && !s.cleanup),
        }
    }

    fn service_web_reset(&mut self) -> (bool, bool) {
        if !self.web().cleanup {
            let now = self.web_now();
            if self.web().transport.reply_expired(now) {
                self.abort_web_reply();
            }
        }
        // Include any reset published by abort_web_reply in this poll.
        self.web().take_cleanup()
    }
}

struct Flags {
    #[cfg(any(feature = "ctap", test))]
    reserved: bool,
    #[cfg(any(feature = "ctap", test))]
    can_yield: bool,
    execution: Option<bool>,
}

// Specialize each query so the compiler can omit unused flags.
#[inline(always)]
fn snapshot<R>(read: impl FnOnce(Flags) -> R) -> R {
    usb_locked(|| {
        // SAFETY: The mask excludes EP0 writes. Both the Bus and mailbox
        // loans end before the reader receives the copied flags.
        read(unsafe { enter(Bus::web_flags) })
    })
}

/// Competitors yield to an EP0 reservation. A command arriving during a Core
/// call waits in the FIFO mailbox and cannot touch the shared byte buffer.
#[cfg(any(feature = "usb-hid", test))]
pub(super) fn block_competitor() -> bool {
    snapshot(|s| s.reserved)
}

/// A retained card selection alone does not own keyboard output.
/// Core still inhibits sampling during chained input and pending responses.
#[cfg(feature = "usb-keyboard")]
pub(super) fn blocks_keyboard() -> bool {
    // SAFETY: Only inspect the EP0 mailbox while the USB IRQ is masked.
    usb_locked(|| unsafe {
        enter(|bus| {
            let s = bus.web();
            s.ccid_waiting || (s.apdu_reserved() && !s.can_yield())
        })
    })
}

/// HID may borrow a completed card session. Core decides which grants survive.
#[cfg(any(feature = "ctap", test))]
pub(super) fn allows_hid() -> bool {
    snapshot(|s| !s.reserved || s.can_yield)
}

fn ccid_claimable<P: Provider>(
    generation: u32,
    bus: &mut Bus,
    _turn: &mut Foreground<'_, P>,
) -> Option<bool> {
    // The IRQ can reset CCID alone while WebUSB remains configured.
    // Check the original generation under the same mask as the handoff.
    if crate::transport::ccid::io::cancelled(generation) {
        return None;
    }
    if !bus.web().apdu_reserved() {
        return Some(false);
    }
    // SAFETY: The exclusive foreground turn excludes Core access and the
    // WebUSB borrow ends before querying retained Core state.
    if !bus.web().can_yield() || !unsafe { can_preempt() } {
        return None;
    }
    Some(true)
}

/// Reserve CCID reception without releasing a completed WebUSB session.
pub(super) fn reserve_ccid<P: Provider>(generation: u32, turn: &mut Foreground<'_, P>) -> bool {
    // SAFETY: The mask keeps the reservation and Core ownership snapshots consistent.
    usb_locked(|| unsafe {
        enter(|bus| {
            let admitted = ccid_claimable(generation, bus, turn).is_some();
            bus.web().ccid_waiting |= admitted;
            admitted
        })
    })
}

/// Release only CCID's RX reservation, preserving a foreign WebUSB session.
pub(super) fn release_ccid() {
    // SAFETY: The mask excludes EP0 while releasing the foreground reservation.
    usb_locked(|| unsafe { enter(|bus| bus.web().ccid_waiting = false) });
}

/// Commit a CCID command or power request. Only a completed WebUSB session
/// with no retained Core workspace can be released. A free bus needs no reset.
pub(super) fn commit_ccid<P: Provider>(generation: u32, turn: &mut Foreground<'_, P>) -> bool {
    let claim = |bus: &mut Bus| {
        let release = ccid_claimable(generation, bus, turn)?;
        let reset = release && bus.web().session == CardSession::Committed;
        // Superseding an uncommitted OUT can drop the reservation while a
        // completed IN still needs erasure. Retire it before every takeover.
        let clear = core::mem::take(&mut bus.web().clear_reply);
        if release {
            bus.web().release();
        }
        Some((reset, clear))
    };
    // SAFETY: One mask covers the reservation check and release. No board
    // callback may reenter the controller during this operation.
    let Some((reset, clear)) = usb_locked(|| unsafe { enter(claim) }) else {
        return false;
    };
    if clear {
        // SAFETY: EP0 has finished and CCID has not borrowed the allocation.
        unsafe { crate::transport::ccid::wipe_shared() };
    }
    if reset {
        // Both the mailbox borrow and the mask ended before reset.
        reset_card(turn);
    }
    true
}

#[cfg(test)]
pub(crate) unsafe fn assert_packet_erased() {
    // SAFETY: The serialized fixture inspects the mailbox under the USB mask.
    let packet = usb_locked(|| unsafe { enter(|bus| bus.web().packet) });
    assert_eq!(packet, [0; EP0_PACKET_BYTES]);
}
pub fn pointer(offset: usize) -> *const u8 {
    crate::transport::ccid::ck_ccid_response_buffer().wrapping_add(offset)
}

/// Consume an IRQ-published lifecycle event without admitting another command.
pub(crate) unsafe fn service_reset<P: Provider>() {
    // SAFETY: Serialized foreground service holds the mask and no class borrow.
    let (cleanup, clear) = usb_locked(|| unsafe { enter(Bus::service_web_reset) });
    if cleanup {
        // SAFETY: The serialized foreground holds neither Core nor the mailbox.
        #[cfg(not(test))]
        unsafe {
            crate::entry::engine::with_core::<P, _>(|core, p| {
                core.reset_apdu_interface(OWNER_WEBUSB, p)
            });
        }
        #[cfg(test)]
        crate::transport::usb::tests::ck_core_reset();
    }
    if clear {
        // SAFETY: EP0 has stopped and only foreground admission can reuse the bytes.
        unsafe { crate::transport::ccid::wipe_shared() };
    }
}

/// # Safety
/// Call on the serialized foreground under the USB mask, outside Core and
/// other class borrows. Keep the mask through FIFO release and execution claim.
unsafe fn take_command(bus: &mut Bus) -> Option<(usize, bool)> {
    // A reset may have arrived after service_reset dropped the mask.
    if bus.web().cleanup || bus.web().clear_input || bus.web().clear_reply {
        return None;
    }
    let now = bus.web_now();
    let (waiting, session) = {
        let state = bus.web();
        state.transport.expire(now);
        (state.waiting, state.session)
    };
    let admission = waiting.then(|| {
        // SAFETY: Release WebUSB before asking CCID, which can query Core or
        // take a nested USB snapshot. The serialized foreground owns all classes.
        let idle = session != CardSession::Idle || unsafe { ck_ccid_idle() != 0 };
        #[cfg(feature = "usb-hid")]
        // SAFETY: No HID link borrow is live during foreground admission.
        let idle = idle && unsafe { ck_hid_busy() == 0 };
        idle
    });
    match bus.web().receive(admission, now) {
        Packet::None => {}
        Packet::Complete => bus.web_admission(true, true),
        Packet::Reject => {
            bus.web_admission(false, false);
            return None;
        }
        Packet::Copy(offset) => {
            // SAFETY: Only an admitted RX packet reaches this point. No IN
            // lease or other class can own the shared bytes while receiving.
            let buffer =
                unsafe { &mut *crate::transport::ccid::ck_ccid_response_buffer().cast::<Shared>() };
            let complete = bus.web().copy_packet(buffer, offset);
            bus.web_admission(true, complete);
        }
    }
    // Recheck the post-callback state before claiming execution.
    bus.web().command()
}

#[inline(never)]
/// # Safety
/// Use the installed Provider on the serialized main loop, outside any existing Core borrow.
pub unsafe fn poll<P: Provider>() {
    #[cfg(feature = "nfc")]
    if crate::transport::nfc::is_nfc() != 0 {
        return;
    }
    // SAFETY: No Core or class borrow is live during lifecycle service.
    unsafe { service_reset::<P>() };
    // SAFETY: One foreground USB lock covers admission through execution claim.
    let Some((length, prepare)) = usb_locked(|| unsafe { enter(|bus| take_command(bus)) }) else {
        return;
    };
    // SAFETY: Execution leases the shared allocation until finish. An IRQ can
    // cancel the command but only the main loop may clear its input.
    let buffer =
        unsafe { &mut *crate::transport::ccid::ck_ccid_response_buffer().cast::<Shared>() };
    let malformed = canokey_protocol::apdu::parse(&buffer[..length]).is_err();
    let n = if malformed {
        // Malformed input must not cancel an earlier FIDO chain.
        buffer[..2].copy_from_slice(&canokey_protocol::response::StatusWord::WRONG_LENGTH.bytes());
        2
    } else {
        let run = |mut turn: Foreground<'_, P>| {
            if prepare {
                reset_card(&mut turn);
            }
            P::with_usb_activity(|| exchange(&mut turn, buffer, length))
        };
        // SAFETY: The installed foreground owns this command. IRQ and progress
        // handlers cannot enter Core, and no WebUSB state borrow crosses it.
        unsafe { Foreground::<P>::enter(run) }.unwrap_or_else(|| {
            // Preserve a pollable APDU failure on a response-source error.
            buffer[..2].copy_from_slice(&[0x6f, 0]);
            2
        })
    };
    // A short reply leaves the request tail in the same allocation.
    canokey_platform_api::MemoryBackend.wipe(&mut buffer[n..]);
    let publish = |bus: &mut Bus| {
        let now = bus.web_now();
        if !malformed {
            bus.web().session = CardSession::Committed;
        }
        bus.web().publish(n, now);
    };
    // SAFETY: The shared buffer borrow ended before masked publication.
    usb_locked(|| unsafe { enter(publish) });
}

pub(super) fn progress() -> Option<bool> {
    snapshot(|s| s.execution)
}

fn reset_card<P: Provider>(turn: &mut Foreground<'_, P>) {
    #[cfg(not(test))]
    turn.with_core(|core, p| core.reset(p));
    #[cfg(test)]
    {
        let _ = turn;
        crate::transport::usb::tests::ck_core_reset();
    }
}

// Keep each platform loan local to its stage, including the abort path.
#[cfg(not(test))]
fn exchange<P: Provider>(
    turn: &mut Foreground<'_, P>,
    buffer: &mut Shared,
    length: usize,
) -> Option<usize> {
    let error = turn
        .with_core(|core, p| core.begin_frame(OWNER_WEBUSB, length, p))
        .and_then(|()| turn.with_core(|core, p| core.feed_frame(&buffer[..length], p)))
        .err();
    // The input borrow ends before the in-place response begins.
    turn.with_core(|core, p| {
        let reply = if let Some(sw) = error {
            core.abort_request(OWNER_WEBUSB, p);
            canokey_core::runtime::engine::Reply::Status(sw)
        } else {
            core.end_frame(p)
        };
        core.transmit(reply, &mut buffer[..RESPONSE_LIMIT], p).ok()
    })
}
#[cfg(test)]
fn exchange<P: Provider>(
    _: &mut Foreground<'_, P>,
    buffer: &mut Shared,
    length: usize,
) -> Option<usize> {
    use crate::transport::usb::tests::{web_begin, web_feed, web_finish};
    web_begin(length);
    web_feed(&buffer[..length]);
    // SAFETY: The fixture owns the controller and exclusive response buffer.
    unsafe { web_finish(OWNER_WEBUSB, &mut buffer[..RESPONSE_LIMIT]) }
}
