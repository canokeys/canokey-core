// SPDX-License-Identifier: Apache-2.0
//! Serialized CCID entrypoint. IRQs operate only the platform packet mailbox.
#[cfg(all(feature = "ctap", feature = "usb-hid"))]
use crate::transport::hid::link::ck_hid_busy;
use canokey_core::runtime::ccid::{Backend, Transport};
use canokey_protocol::ccid::HEADER;

use crate::entry::{Provider, engine};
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

unsafe fn ccid() -> Option<&'static mut Transport> {
    // SAFETY: Only the serialized foreground accesses the tag. Match the
    // raw place without borrowing the whole enum while NFC owns the frame.
    unsafe {
        match *core::ptr::addr_of_mut!(RECEIVER) {
            Receiver::Ccid(ref mut transport) => Some(transport),
            #[cfg(all(feature = "nfc", feature = "usb-device"))]
            Receiver::Nfc(_) => None,
        }
    }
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

static mut GENERATION: u32 = u32::MAX;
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
#[repr(C)]
struct SharedIo {
    response: [u8; RESPONSE_BYTES],
    envelope_tail: [u8; SHARED_IO_BYTES - RESPONSE_BYTES],
}
static mut RESPONSE: SharedIo = SharedIo {
    response: [0; RESPONSE_BYTES],
    envelope_tail: [0; SHARED_IO_BYTES - RESPONSE_BYTES],
};
// Passive status/parameter replies and refused commands remain live while
// WebUSB owns SharedIo. Endpoint completion protects this small TX lease too.
static mut CONTROL_RESPONSE: [u8; canokey_core::runtime::ccid::CONTROL_REPLY] =
    [0; canokey_core::runtime::ccid::CONTROL_REPLY];
use self::io::{
    ck_ccid_io_arm, ck_ccid_io_disarm, ck_ccid_io_generation, ck_ccid_io_idle, ck_ccid_io_pending,
    ck_ccid_io_submit, ck_ccid_io_take,
};
#[cfg(all(feature = "ctap", not(feature = "usb-hid")))]
unsafe extern "C" {
    fn ck_hid_busy() -> u8;
}
// Constructed only by serialized main-loop poll/progress. Backend execution
// never overlaps a live Core borrow; progress only services transport mailboxes.
struct Platform<P> {
    generation: u32,
    provider: core::marker::PhantomData<P>,
}
impl<P: Provider> Backend for Platform<P> {
    #[cfg(feature = "usb-device")]
    fn reply_time(&self) -> u32 {
        io::now()
    }
    fn admit(&mut self) -> bool {
        // The shared receiver calls this only after a complete, valid
        // bounded XfrBlock header. Fragmented headers therefore cannot
        // reserve early or skip foreign-owner admission on completion.
        if hid_busy() {
            return false;
        }
        #[cfg(feature = "usb-webusb")]
        // SAFETY: The serialized CCID loop owns the engine and uses the installed Provider for applet calls.
        unsafe {
            !crate::transport::webusb::block_competitor()
                || crate::transport::webusb::try_preempt::<P>(true, false)
        }
        #[cfg(not(feature = "usb-webusb"))]
        {
            true
        }
    }
    fn reset(&mut self) {
        // SAFETY: The serialized main loop owns Core, and this call uses the installed Provider.
        unsafe {
            #[cfg(feature = "usb-device")]
            if !crate::transport::usb::global_reset_pending() {
                return engine::with_core::<P, _>(|core, p| {
                    core.reset_apdu_interface(OWNER_CCID, p)
                });
            }
            engine::reset::<P>()
        }
    }
    fn slot_power(&mut self) -> bool {
        // SAFETY: The serialized CCID loop owns the engine and uses the installed Provider for applet calls.
        unsafe {
            // Power commands validate their complete envelope before reset.
            // A refused reset preserves foreign selection and continuations.
            #[cfg(feature = "usb-webusb")]
            if crate::transport::webusb::block_competitor()
                && !crate::transport::webusb::try_preempt::<P>(true, false)
            {
                return false;
            }
            engine::slot_power::<P>();
            true
        }
    }
    fn exchange(&mut self, request: &[u8], out: &mut [u8]) -> Result<usize, ()> {
        let input = request;
        let n = P::with_usb_activity(|| {
            // SAFETY: The serialized CCID loop owns the engine and uses the installed Provider for applet calls.
            unsafe {
                engine::exchange::<P>(
                    OWNER_CCID,
                    input.as_ptr(),
                    input.len(),
                    out.as_mut_ptr(),
                    out.len(),
                )
            }
        });
        if n < 0 { Err(()) } else { Ok(n as usize) }
    }
    fn arm(&mut self, bytes: &[u8; 10], interval: u16) {
        // The extension frame is exactly 10 bytes.
        let length = u8::try_from(bytes.len()).unwrap();
        // SAFETY: The serialized CCID loop owns the engine and uses the installed Provider for applet calls.
        unsafe { ck_ccid_io_arm(self.generation, bytes.as_ptr(), length, interval) }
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
///
/// # Safety
/// Call on the serialized main loop without holding a mutable borrow of the CCID engine.
pub unsafe extern "C" fn ck_ccid_idle() -> u8 {
    // SAFETY: The serialized CCID loop owns the engine and uses the installed Provider for applet calls.
    unsafe {
        if hid_busy() {
            return 1;
        }
        u8::from(
            GENERATION == ck_ccid_io_generation()
                && ck_ccid_io_pending() == 0
                && ck_ccid_io_idle() != 0
                && ccid().is_some_and(|transport| transport.completed_transaction())
                && engine::can_preempt(),
        )
    }
}
// The USB receive window is dead before applet/crypto execution starts.
#[inline(never)]
unsafe fn receive_packet<P: Provider>(
    transport: &mut Transport,
    platform: &mut Platform<P>,
    pending: bool,
) -> bool {
    let mut packet = [0; 64];
    let mut tick = 0;
    // Only consume the packet whose command was admitted by the caller's pending check.
    // An IRQ can enqueue a TRANSFER after an empty check; taking that new packet
    // would bypass HID ownership.
    let n = if pending {
        // SAFETY: The serialized CCID loop owns the engine and uses the installed Provider for applet calls.
        unsafe { ck_ccid_io_take(platform.generation, packet.as_mut_ptr(), &mut tick) }
    } else {
        0
    };
    if n < 0 {
        return false;
    }
    if n > 0 {
        transport.receive_at(&packet[..n as usize], tick, platform);
        canokey_platform_api::MemoryBackend.wipe(&mut packet);
    }
    true
}
/// Only the serialized owner can release this buffer, after hardware TX ends.
pub(super) unsafe fn wipe_shared() {
    // SAFETY: SharedIo is contiguous byte storage with no live endpoint loan.
    unsafe {
        canokey_platform_api::MemoryBackend.wipe(core::slice::from_raw_parts_mut(
            core::ptr::addr_of_mut!(RESPONSE).cast(),
            SHARED_IO_BYTES,
        ));
    }
}

unsafe fn retire_reply(transport: &mut Transport) {
    // A passive CCID poll can complete while WebUSB still owns SharedIo.
    if transport.apdu_in_flight() {
        // SAFETY: The caller observed the CCID endpoint idle.
        unsafe { wipe_shared() }
    }
    transport.completed();
}

/// Serialized reset service, including while USB is not yet configured.
pub(crate) unsafe fn service_reset<P: Provider>() -> bool {
    // SAFETY: The serialized CCID loop owns the engine and uses the installed Provider for applet calls.
    unsafe {
        let generation = ck_ccid_io_generation();
        if GENERATION == generation {
            return false;
        }
        // A CCID-only interface reset cannot revoke a live WebUSB transfer.
        let Some(transport) = ccid() else { return true };
        if transport.owns_reply_buffer() {
            wipe_shared();
        }
        transport.reset(&mut Platform::<P> {
            generation,
            provider: core::marker::PhantomData,
        });
        GENERATION = generation;
        true
    }
}
///
/// # Safety
/// Use the installed Provider on the serialized main loop, outside any existing Core borrow.
pub unsafe fn poll<P: Provider>() {
    // SAFETY: The serialized CCID loop owns the engine and uses the installed Provider for applet calls.
    unsafe {
        #[cfg(feature = "nfc")]
        if crate::transport::nfc::is_nfc() != 0 {
            return;
        }
        if service_reset::<P>() {
            return;
        }
        let generation = ck_ccid_io_generation();
        let mut platform = Platform::<P> {
            generation,
            provider: core::marker::PhantomData,
        };
        let Some(transport) = ccid() else { return };
        // Foreign HID RX/TX permits only independent
        // control replies and refused-body drain, never shared APDU execution.
        let busy = hid_busy();
        let pending = ck_ccid_io_pending() != 0;
        // Retire the previous reply before another request can use SharedIo.
        if ck_ccid_io_idle() != 0 {
            retire_reply(transport);
        }
        #[cfg(feature = "usb-device")]
        if transport.reply_expired(io::now(), canokey_core::runtime::usb::REPLY_TIMEOUT_MS)
            && crate::transport::usb::abort_ccid_reply(generation, transport.in_flight())
        {
            service_reset::<P>();
            return;
        }
        if transport.can_receive() && !receive_packet(transport, &mut platform, pending) {
            return;
        }

        // Consume the mailbox's arrival tick before applying main-loop time:
        // delayed polling must not expire a continuation that arrived on time.
        transport.timeout(io::now(), &mut platform);
        // Even an immutable slice into SharedIo would overlap a WebUSB
        // completion IRQ while CCID is idle or has only a partial header.
        if transport.can_receive() || generation != ck_ccid_io_generation() {
            return;
        }
        let (output, capacity) = if transport.needs_apdu_buffer() {
            (
                core::ptr::addr_of_mut!(RESPONSE).cast::<u8>(),
                RESPONSE_BYTES,
            )
        } else {
            (
                core::ptr::addr_of_mut!(CONTROL_RESPONSE).cast::<u8>(),
                canokey_core::runtime::ccid::CONTROL_REPLY,
            )
        };
        if transport.queued() {
            transport.execute(
                busy,
                &mut platform,
                core::slice::from_raw_parts_mut(output, capacity),
            );
        }
        if generation != ck_ccid_io_generation() {
            return;
        }
        if let Some(reply) = transport.reply(core::slice::from_raw_parts(output, capacity)) {
            if ck_ccid_io_submit(
                generation,
                reply.as_ptr(),
                u16::try_from(reply.len()).unwrap(),
                u8::from(reply.len() % 64 == 0),
            ) == 1
            {
                transport.submitted();
            }
        }
    }
}

#[cfg(any(feature = "usb-webusb", feature = "nfc"))]
/// CCID and WebUSB share this buffer. WebUSB admits commands when CCID is
/// idle, and a busy WebUSB session rejects CCID through `block_competitor`.
pub fn ck_ccid_response_buffer() -> *mut u8 {
    core::ptr::addr_of_mut!(RESPONSE).cast()
}

/// Called only from HID execution, when no CCID borrow is outstanding.
/// Never reset on generation change, consume APDUs/power commands, expire a
/// session or touch the shared workspace. Slot replies use the independent control TX buffer.
#[cfg(all(feature = "usb-device", feature = "usb-hid"))]
#[cfg_attr(test, allow(dead_code))]
pub unsafe fn presence_progress<P: Provider>() {
    // SAFETY: The serialized CCID loop owns the engine and uses the installed Provider for applet calls.
    unsafe {
        let generation = ck_ccid_io_generation();
        if GENERATION != generation || ck_ccid_io_idle() == 0 {
            return;
        }
        let Some(transport) = ccid() else { return };
        retire_reply(transport);
        let mut platform = Platform::<P> {
            generation,
            provider: core::marker::PhantomData,
        };
        if transport.completed_transaction() {
            let mut packet = [0; HEADER];
            if !crate::transport::ccid::io::take_presence(generation, &mut packet) {
                return;
            }
            transport.receive_at(&packet, 0, &mut platform);
            // take_presence admits only bodyless SLOT_STATUS: execute cannot
            // invoke the backend's reset, exchange or scratch operations.
            transport.execute(
                true,
                &mut platform,
                &mut *core::ptr::addr_of_mut!(CONTROL_RESPONSE),
            );
        }
        if transport.presence_reply() {
            if let Some(reply) = transport.reply(&*core::ptr::addr_of!(CONTROL_RESPONSE)) {
                if ck_ccid_io_submit(
                    generation,
                    reply.as_ptr(),
                    u16::try_from(reply.len()).unwrap(),
                    0,
                ) == 1
                {
                    transport.submitted();
                }
            }
        }
    }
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
        assert!(ccid().is_none());
        assert!(frame.iter().all(|byte| *byte == 0xa5));
        assert!(bind_nfc_frame().iter().all(|byte| *byte == 0));
        release_nfc_frame();
        assert!(ccid().unwrap().completed_transaction());
    }
}

pub(crate) mod io;
