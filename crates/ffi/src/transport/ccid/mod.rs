// SPDX-License-Identifier: Apache-2.0
//! Serialized CCID entrypoint. IRQs operate only the platform packet mailbox.
#[cfg(all(feature = "ctap", feature = "usb-hid"))]
use crate::transport::hid::link::ck_hid_busy;
use canokey_core::runtime::ccid::{Backend, Transport};
use canokey_protocol::ccid::HEADER;
use canokey_protocol::usb::DATA_PACKET_BYTES;
use core::sync::atomic::{AtomicU32, Ordering::Relaxed};

use crate::entry::{
    Provider,
    engine::{self, Foreground},
};
use canokey_core::runtime::owners::OWNER_CCID;

// A stopped USB controller has no further use for the foreground CCID
// receiver. Its IRQ mailboxes and the APDU reply remain separate. An
// explicit tag keeps the mode check disjoint from the borrowed RF bytes.
#[cfg_attr(all(feature = "nfc", feature = "usb-device"), repr(C, u8))]
enum Receiver {
    Ccid(Transport),
    #[cfg(all(feature = "nfc", feature = "usb-device"))]
    Nfc([u8; size_of::<Transport>()]),
}
static mut RECEIVER: Receiver = Receiver::Ccid(Transport::new());

#[inline]
unsafe fn with_ccid<R>(run: impl FnOnce(&mut Transport) -> R) -> Option<R> {
    // SAFETY: Only the serialized foreground accesses the tag. Match the
    // raw place without borrowing the whole enum while NFC owns the frame.
    let transport = unsafe {
        match *core::ptr::addr_of_mut!(RECEIVER) {
            Receiver::Ccid(ref mut transport) => transport,
            #[cfg(all(feature = "nfc", feature = "usb-device"))]
            Receiver::Nfc(_) => return None,
        }
    };
    Some(run(transport))
}

#[cfg(all(feature = "nfc", feature = "usb-device"))]
pub(super) unsafe fn bind_nfc_frame() -> &'static mut [u8; canokey_protocol::nfc::MAX_FRAME_BYTES] {
    const _: () = assert!(canokey_protocol::nfc::MAX_FRAME_BYTES <= size_of::<Transport>());
    // SAFETY: USB is stopped, no poll is live and the caller dropped the old
    // frame under the NFC lock. Initialize the entire former CCID payload.
    unsafe {
        RECEIVER = Receiver::Nfc([0; size_of::<Transport>()]);
        let Receiver::Nfc(bytes) = &mut *core::ptr::addr_of_mut!(RECEIVER) else {
            unreachable!()
        };
        bytes.first_chunk_mut().unwrap()
    }
}

#[cfg(all(feature = "nfc", feature = "usb-device"))]
pub(super) unsafe fn release_nfc_frame() {
    // SAFETY: Boot mode selection runs before either IRQ can fire and the
    // caller has already released the NFC I/O binding.
    unsafe {
        if let Receiver::Nfc(ref mut bytes) = *core::ptr::addr_of_mut!(RECEIVER) {
            canokey_platform_api::MemoryBackend.wipe(bytes);
            RECEIVER = Receiver::Ccid(Transport::new());
        }
    }
}

// Only the foreground acknowledges a reset. The IRQ publishes a separate
// generation in io. A snapshot never grants access to the receiver or TX.
static SERVICED: AtomicU32 = AtomicU32::new(u32::MAX);
// Endpoint-owned bytes are outside Transport. Polling/timeout may mutably
// borrow Transport while the USB IRQ reads this buffer through its TX lease.
const RESPONSE_BYTES: usize = HEADER + canokey_core::runtime::ccid::REPLY;
// With WebUSB, its 288-byte command limit covers both its envelope and the
// smaller CCID header plus short APDU reply. Otherwise only that reply fits.
#[cfg(feature = "usb-webusb")]
pub(crate) const SHARED_IO_BYTES: usize = canokey_core::runtime::webusb::COMMAND_LIMIT;
#[cfg(not(feature = "usb-webusb"))]
pub(crate) const SHARED_IO_BYTES: usize = RESPONSE_BYTES;
const _: () = assert!(SHARED_IO_BYTES >= RESPONSE_BYTES);
static mut RESPONSE: [u8; SHARED_IO_BYTES] = [0; SHARED_IO_BYTES];
// Passive status/parameter replies and refused commands remain live while
// WebUSB owns RESPONSE. Endpoint completion protects this small TX lease too.
static mut CONTROL_RESPONSE: [u8; canokey_core::runtime::ccid::CONTROL_REPLY] =
    [0; canokey_core::runtime::ccid::CONTROL_REPLY];
use self::io::{
    ck_ccid_io_arm, ck_ccid_io_disarm, ck_ccid_io_generation, ck_ccid_io_pending,
    ck_ccid_io_submit, ck_ccid_io_take,
};
#[cfg(all(feature = "ctap", not(feature = "usb-hid")))]
unsafe extern "C" {
    fn ck_hid_busy() -> u8;
}
// Only foreground poll/reset can construct a backend. HID progress
// can queue slot status without obtaining a turn or entering Core.
struct Platform<'turn, P> {
    generation: u32,
    turn: Foreground<'turn, P>,
}
impl<P: Provider> Backend for Platform<'_, P> {
    #[cfg(feature = "usb-device")]
    fn reply_time(&self) -> u32 {
        io::now()
    }
    fn abort_pending(&self) -> bool {
        io::cancelled(self.generation)
    }
    fn admit(&mut self) -> bool {
        // The shared receiver calls this only after a complete, valid
        // bounded XfrBlock header. Preserve the previous owner until commit.
        if hid_busy() {
            return false;
        }
        #[cfg(feature = "usb-webusb")]
        {
            crate::transport::webusb::reserve_ccid(self.generation, &mut self.turn)
        }
        #[cfg(not(feature = "usb-webusb"))]
        {
            true
        }
    }
    fn commit(&mut self) -> bool {
        if hid_busy() {
            return false;
        }
        #[cfg(feature = "usb-webusb")]
        {
            crate::transport::webusb::commit_ccid(self.generation, &mut self.turn)
        }
        #[cfg(not(feature = "usb-webusb"))]
        {
            true
        }
    }
    fn release(&mut self) {
        #[cfg(feature = "usb-webusb")]
        crate::transport::webusb::release_ccid();
    }
    fn reset(&mut self) {
        #[cfg(feature = "usb-device")]
        if !crate::transport::usb::global_reset_pending() {
            return self
                .turn
                .with_core(|core, p| core.reset_apdu_interface(OWNER_CCID, p));
        }
        self.turn.with_core(|core, p| core.reset(p));
    }
    fn slot_power(&mut self) -> bool {
        // A refused reset preserves foreign selection and continuations.
        #[cfg(feature = "usb-webusb")]
        if !crate::transport::webusb::commit_ccid(self.generation, &mut self.turn) {
            return false;
        }
        self.turn.with_core(|core, p| core.slot_power(p));
        true
    }
    fn exchange(&mut self, request: &[u8], out: &mut [u8]) -> Result<usize, ()> {
        P::with_usb_activity(|| self.turn.exchange(OWNER_CCID, request, out))
    }
    fn arm(&mut self, bytes: &[u8; HEADER], interval: u16) {
        // SAFETY: The serialized CCID loop owns the engine and uses the installed Provider for applet calls.
        unsafe { ck_ccid_io_arm(self.generation, bytes, interval) }
    }
    fn disarm(&mut self) {
        // SAFETY: The serialized CCID loop owns the engine and uses the installed Provider for applet calls.
        unsafe { ck_ccid_io_disarm() }
    }
}
fn hid_busy() -> bool {
    #[cfg(feature = "ctap")]
    // SAFETY: The serialized CCID loop owns the engine and uses the installed Provider for applet calls.
    unsafe {
        ck_hid_busy() != 0
    }
    #[cfg(not(feature = "ctap"))]
    {
        false
    }
}
/// Check CCID and Core independently of the requesting transport. A previous
/// HID response can still be marked active when the next command starts.
///
/// # Safety
/// Call on the serialized main loop outside any CCID or Core borrow.
pub unsafe extern "C" fn ck_ccid_idle() -> u8 {
    if SERVICED.load(Relaxed) != ck_ccid_io_generation() || ck_ccid_io_pending() != 0 {
        return 0;
    }
    // SAFETY: The serialized caller holds no receiver or Core borrow. Release
    // the receiver before querying Core for retained command/response state.
    unsafe {
        u8::from(
            io::idle()
                && with_ccid(|transport| transport.completed_transaction()).unwrap_or(false)
                && engine::can_preempt(),
        )
    }
}
// The USB receive window is dead before applet/crypto execution starts.
#[inline(never)]
fn receive_packet<P: Provider>(
    transport: &mut Transport,
    platform: &mut Platform<'_, P>,
    pending: bool,
) -> bool {
    // Only consume the packet whose command was admitted by the caller's pending check.
    // An IRQ can enqueue a TRANSFER after an empty check; taking that new packet
    // would bypass HID ownership.
    if !pending {
        return true;
    }
    let mut packet = [0; DATA_PACKET_BYTES];
    let mut tick = 0;
    // SAFETY: Only the serialized CCID loop consumes the IRQ mailbox.
    let Some(n) = (unsafe { ck_ccid_io_take(platform.generation, &mut packet, &mut tick) }) else {
        return false;
    };
    if n != 0 {
        transport.receive_at(&packet[..n], tick, platform);
        canokey_platform_api::MemoryBackend.wipe(&mut packet);
    }
    true
}
/// Only the serialized owner can release this buffer, after hardware TX ends.
pub(super) unsafe fn wipe_shared() {
    // SAFETY: The owner has released the entire initialized allocation.
    let bytes = unsafe { &mut *core::ptr::addr_of_mut!(RESPONSE) };
    canokey_platform_api::MemoryBackend.wipe(bytes);
}

// Caller has exclusive access to the active receiver. Idle is required even
// for a ZLP and a passive completion never releases a WebUSB allocation.
unsafe fn retire_if_idle(transport: &mut Transport) -> bool {
    if !io::idle() {
        return false;
    }
    if transport.apdu_in_flight() {
        // SAFETY: CCID owned the APDU reply and the endpoint has released it.
        unsafe { wipe_shared() };
    }
    transport.completed();
    true
}

/// Return true if ABORT replaced a committed APDU reply before first IN.
///
/// # Safety
/// Only pass the static output selected for this receiver. A successful
/// submission lends it to IN until hardware completion or endpoint reset.
#[inline(always)]
unsafe fn submit_reply(generation: u32, transport: &mut Transport, output: &mut [u8]) -> bool {
    crate::transport::usb_locked(|| {
        if generation != ck_ccid_io_generation() {
            return false;
        }
        let abort = io::abort_sequence();
        let paired = abort.is_some_and(|seq| transport.apply_abort(seq, output));
        let Some(reply) = transport.reply(output) else {
            return false;
        };
        let n = u16::try_from(reply.len()).unwrap();
        let zlp = u8::from(reply.len().is_multiple_of(DATA_PACKET_BYTES));
        // SAFETY: The owner leaves the accepted output unchanged while in flight.
        if unsafe { ck_ccid_io_submit(generation, reply.as_ptr(), n, zlp) } == 1 {
            transport.submitted();
            if paired {
                io::clear_abort();
            }
            return abort.is_some() && transport.apdu_in_flight();
        }
        false
    })
}

// Keep the generation validated at entry. Resampling after a successful
// check could pair a pre-reset receiver with a new controller generation.
unsafe fn synchronize<P: Provider>() -> Option<u32> {
    let generation = ck_ccid_io_generation();
    if SERVICED.load(Relaxed) == generation {
        return Some(generation);
    }
    let reset = |transport: &mut Transport| {
        // A CCID-only interface reset cannot revoke a live WebUSB transfer.
        if transport.owns_reply_buffer() {
            // SAFETY: The controller stopped the old IN lease before reset.
            unsafe { wipe_shared() };
        }
        // SAFETY: Reset service runs on the installed foreground outside Core.
        unsafe {
            Foreground::<P>::enter(|turn| transport.reset(&mut Platform { generation, turn }))
        };
        SERVICED.store(generation, Relaxed);
    };
    // SAFETY: The serialized caller holds no receiver loan during reset.
    unsafe { with_ccid(reset) };
    None
}

/// Serialized reset service, including while USB is not yet configured.
pub(crate) unsafe fn service_reset<P: Provider>() -> bool {
    // SAFETY: The installed foreground runs reset service outside Core.
    unsafe { synchronize::<P>() }.is_none()
}

impl<P: Provider> Platform<'_, P> {
    fn poll(&mut self, transport: &mut Transport) -> bool {
        // Foreign HID RX/TX permits independent control replies and refused
        // body drain. Snapshot the mailbox before observing endpoint idle.
        let busy = hid_busy();
        let pending = ck_ccid_io_pending() != 0;
        // SAFETY: Only the serialized poller can retire this receiver's IN.
        unsafe { retire_if_idle(transport) };
        #[cfg(feature = "usb-device")]
        if transport.reply_expired(io::now(), canokey_core::runtime::usb::REPLY_TIMEOUT_MS)
            && crate::transport::usb::abort_ccid_reply(self.generation, transport.in_flight())
        {
            return true;
        }
        if transport.can_receive() && !receive_packet(transport, self, pending) {
            return false;
        }
        // Use the arrival tick before applying main-loop time. A delayed poll
        // must not expire a continuation that was delivered on time.
        transport.timeout(io::now(), self);
        if transport.can_receive()
            || transport.in_flight()
            || (!self.abort_pending() && transport.waiting_for_abort(io::now()))
            || self.generation != ck_ccid_io_generation()
        {
            return false;
        }
        // Commit before selecting storage. Only a committed short APDU owns
        // the shared reply; every other response uses independent storage.
        transport.prepare(busy, self);
        // SAFETY: Only Queued or an unsubmitted Reply remains. A committed
        // XfrBlock owns the short APDU window until IN completion or reset.
        let output: &mut [u8] = if transport.needs_apdu_buffer() {
            // SAFETY: No endpoint or foreign transport holds this APDU lease.
            let shared = unsafe { &mut *core::ptr::addr_of_mut!(RESPONSE) };
            &mut shared[..RESPONSE_BYTES]
        } else {
            // SAFETY: No endpoint owns this receiver's control buffer.
            unsafe { &mut *core::ptr::addr_of_mut!(CONTROL_RESPONSE) }
        };
        if transport.queued() {
            transport.execute(busy, self, output);
        }
        if self.generation == ck_ccid_io_generation() {
            // SAFETY: Both outputs are static. Submission rechecks the generation
            // under the USB mask and blocks reuse until the endpoint releases IN.
            if unsafe { submit_reply(self.generation, transport, output) } {
                // The error header is now independent of Core. Retire any
                // unsent continuation after releasing the USB mask.
                self.turn
                    .with_core(|core, p| core.abort_request(OWNER_CCID, p));
            }
        }
        false
    }
}

/// # Safety
/// Use the installed Provider on the serialized main loop, outside any existing Core borrow.
pub unsafe fn poll<P: Provider>() {
    #[cfg(feature = "nfc")]
    if crate::transport::nfc::is_nfc() != 0 {
        return;
    }
    // SAFETY: No receiver or Core operation is active during reset service.
    let Some(generation) = (unsafe { synchronize::<P>() }) else {
        return;
    };
    let step = |transport: &mut Transport| {
        // SAFETY: Only this foreground turn can execute APDUs. Its progress
        // callbacks service IRQ mailboxes, never this receiver.
        unsafe { Foreground::<P>::enter(|turn| Platform { generation, turn }.poll(transport)) }
    };
    // SAFETY: The receiver loan must end before abort cleanup reacquires it.
    if unsafe { with_ccid(step) } == Some(true) {
        // SAFETY: Both the receiver loan and foreground turn have ended.
        unsafe { service_reset::<P>() };
    }
}

#[cfg(any(feature = "usb-webusb", feature = "nfc"))]
/// CCID and WebUSB share this buffer. WebUSB admits commands when CCID is
/// idle, and a busy WebUSB session rejects CCID through `reserve_ccid`.
pub fn ck_ccid_response_buffer() -> *mut u8 {
    core::ptr::addr_of_mut!(RESPONSE).cast()
}

/// Called only from HID execution, when no CCID borrow is outstanding.
/// No foreground turn is available here. Never dispatch APDUs, expire a
/// session or acknowledge a reset from a progress callback.
#[cfg(any(
    all(feature = "usb-device", feature = "usb-hid"),
    all(test, not(feature = "usb-device"))
))]
#[cfg_attr(test, allow(dead_code))]
pub unsafe fn presence_progress() {
    let generation = ck_ccid_io_generation();
    if SERVICED.load(Relaxed) != generation {
        return;
    }
    let progress = |transport: &mut Transport| {
        // SAFETY: HID progress has exclusive access to the idle CCID receiver.
        if !unsafe { retire_if_idle(transport) } {
            return;
        }
        if transport.completed_transaction() {
            let mut packet = [0; HEADER];
            // SAFETY: Only a complete slot-status request may leave the FIFO.
            if !unsafe { io::take_presence(generation, &mut packet) } {
                return;
            }
            let now = io::now();
            // SAFETY: IN is idle and status uses only the independent control buffer.
            let control = unsafe { &mut *core::ptr::addr_of_mut!(CONTROL_RESPONSE) };
            transport.queue_slot_status(&packet, now, control);
        }
        if transport.presence_reply() {
            // SAFETY: A status reply is static, not yet submitted and remains
            // untouched until the controller releases IN.
            unsafe {
                submit_reply(
                    generation,
                    transport,
                    &mut *core::ptr::addr_of_mut!(CONTROL_RESPONSE),
                )
            };
        }
    };
    // SAFETY: HID execution cannot overlap the foreground CCID poller.
    unsafe { with_ccid(progress) };
}

#[cfg(all(test, feature = "nfc", feature = "usb-device"))]
#[test]
fn receiver_has_one_owner_and_rebinds_cleanly() {
    let _guard = crate::TRANSPORT_TEST_LOCK.lock().unwrap();
    // SAFETY: Neither IRQ nor foreground polling runs in this fixture.
    // End each frame loan before replacing the receiver.
    unsafe {
        let frame = bind_nfc_frame();
        frame.fill(0xa5);
        assert!(with_ccid(|_| ()).is_none());
        assert!(frame.iter().all(|byte| *byte == 0xa5));
        assert!(bind_nfc_frame().iter().all(|byte| *byte == 0));
        release_nfc_frame();
        assert!(with_ccid(|transport| transport.completed_transaction()).unwrap());
    }
}

pub(crate) mod io;
