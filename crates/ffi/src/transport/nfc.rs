// SPDX-License-Identifier: Apache-2.0
//! NFC facade: IRQ-local bus/WTX state is disjoint from main-loop Link/Core.
//! Dual-interface devices reuse the CCID buffer while USB is inactive.
//! No borrow of IRQ state crosses a Core call.
#[cfg(test)]
pub(crate) mod tests;
use crate::entry::Provider;
#[cfg(not(test))]
use crate::entry::engine::{Foreground, reset as ck_core_reset};
use crate::sys::ck_nfc_io_delay;
use crate::sys::ck_nfc_io_lock;
use crate::sys::ck_nfc_io_now;
use crate::sys::ck_nfc_io_read;
use crate::sys::ck_nfc_io_schedule;
use crate::sys::ck_nfc_io_select;
use crate::sys::ck_nfc_io_unlock;
use crate::sys::ck_nfc_io_write;
#[cfg(feature = "usb-ccid")]
use crate::transport::ccid::ck_ccid_response_buffer as response_buffer;
#[cfg(all(not(test), feature = "usb-device"))]
use crate::transport::usb::deinit;
use core::sync::atomic::{AtomicBool, Ordering::Relaxed};

// NFC-only devices have no CCID allocation to borrow. Requests and replies
// use the same short APDU storage, owned solely by the foreground poller.
#[cfg(not(feature = "usb-ccid"))]
fn response_buffer() -> *mut u8 {
    static mut FRAME: Apdu = [0; apdu::SHORT_FRAME_BYTES];
    core::ptr::addr_of_mut!(FRAME).cast()
}
type Apdu = [u8; apdu::SHORT_FRAME_BYTES];
const _: () = assert!(apdu::SHORT_FRAME_BYTES >= apdu::SHORT_REPLY_BYTES);
#[cfg(feature = "usb-ccid")]
const _: () = assert!(crate::transport::ccid::SHARED_IO_BYTES >= apdu::SHORT_FRAME_BYTES);
const _: () = assert!(apdu::SHORT_REPLY_BYTES <= u16::MAX as usize);
use canokey_core::runtime::nfc::request::{Backend as ReceiveBackend, Rejection, Request};
use canokey_core::runtime::{
    nfc::{Event, Link, Response, ResponseBudget},
    nfc_io::Chip,
};
#[cfg(feature = "nfc-presence")]
use canokey_platform_api::contracts::NFC_UP_LIMIT_MS;
use canokey_protocol::response::StatusWord as Sw;
use canokey_protocol::{
    apdu,
    nfc::{self as wire, Packet},
};
const FSC: usize = wire::MAX_FRAME_BYTES;
type Io = canokey_core::runtime::nfc_io::Io<'static, FSC>;
#[cfg(all(test, feature = "usb-device"))]
use tests::deinit;
// CTAP status returned inside the NFC APDU for an oversized FIDO request.
#[cfg(not(test))]
const CTAP_REQUEST_TOO_LARGE: u8 = 0x39;
#[cfg(test)]
unsafe fn ck_core_reset<P: Provider>() {
    // SAFETY: The NFC main loop owns the APDU buffer and link; chip access is serialized by the NFC I/O lock.
    unsafe { tests::ck_core_reset() }
}
use state::{ApduAccess, ChipAccess, Hardware, with_io, with_session};
pub use state::{ck_nfc_configure, ck_nfc_silence};

impl Chip for Hardware {
    fn wipe_discarded(&mut self, bytes: &mut [u8; wire::FIFO_BYTES]) {
        canokey_platform_api::MemoryBackend.wipe(bytes);
    }
    fn read(&mut self, address: u16, out: &mut [u8]) -> bool {
        let Ok(n) = u8::try_from(out.len()) else {
            return false;
        };
        // SAFETY: The slice provides the live region for the checked chip I/O byte count.
        unsafe { ck_nfc_io_read(address, out.as_mut_ptr(), n) == 0 }
    }
    fn write(&mut self, address: u16, bytes: &[u8]) -> bool {
        let Ok(n) = u8::try_from(bytes.len()) else {
            return false;
        };
        // SAFETY: The slice provides the live region for the checked chip I/O byte count.
        unsafe { ck_nfc_io_write(address, bytes.as_ptr(), n) == 0 }
    }
}
impl canokey_core::runtime::nfc_provision::Provision for Hardware {
    fn select(&mut self, active: bool) {
        // SAFETY: The NFC chip callbacks are installed; shared chip state is accessed under the NFC I/O lock.
        unsafe { ck_nfc_io_select(active as u8) }
    }
    fn delay_ms(&mut self, milliseconds: u16) {
        // SAFETY: The NFC chip callbacks are installed; shared chip state is accessed under the NFC I/O lock.
        unsafe { ck_nfc_io_delay(milliseconds) }
    }
}
// The mode is latched before IRQ enable or under the chip lock. Atomic
// access keeps observers independent of the Io and foreground borrows.
// These flags do not publish data or replace the NFC I/O lock.
static ACTIVE: AtomicBool = AtomicBool::new(false);
// Only the serialized foreground consumes or rearms UP. The grant belongs
// to the power cycle and survives link resets and nested Core callbacks.
#[cfg(feature = "nfc-presence")]
static UP_AVAILABLE: AtomicBool = AtomicBool::new(false);

#[repr(C)]
struct Session {
    pending: bool,
    more: bool,
    // Only one short APDU chunk is retained, even for extended responses.
    length: u16,
    generation: u32,
    sent: usize,
    budget: ResponseBudget,
    // The main loop owns framing and transient request backing.
    link: Link,
    request: Request,
    // A foreground loan cannot be transferred to another execution context.
    access: ChipAccess,
}

struct Stager<P>(core::marker::PhantomData<P>);
impl<P: Provider> ReceiveBackend for Stager<P> {
    fn prepare(&mut self, prefix: &[u8; apdu::EXTENDED_HEADER_BYTES]) -> Result<(), Rejection> {
        #[cfg(test)]
        {
            tests::prepare(prefix)
        }
        #[cfg(not(test))]
        {
            // SAFETY: The NFC main loop owns the APDU buffer and link; chip access is serialized by the NFC I/O lock.
            let limit = unsafe {
                crate::entry::engine::with_core::<P, _>(|core, p| core.prepare_nfc(prefix, p))
            }
            .map_err(Rejection::Status)?;
            let body = usize::from(u16::from_be_bytes([prefix[5], prefix[6]]));
            if body > limit as usize {
                return Err(Rejection::TooLarge);
            }
            #[cfg(feature = "ctap")]
            if body <= crate::transport::pke_scratch::capacity::<P>()
                && crate::transport::pke_scratch::acquire::<P>()
            {
                return Ok(());
            }
            Err(Rejection::Status(Sw::UNABLE_TO_PROCESS))
        }
    }
    fn write(&mut self, offset: usize, bytes: &[u8]) -> bool {
        #[cfg(test)]
        {
            tests::stage_write(offset, bytes)
        }
        #[cfg(all(not(test), feature = "ctap"))]
        {
            crate::transport::pke_scratch::write::<P>(offset, bytes)
        }
        #[cfg(all(not(test), not(feature = "ctap")))]
        {
            let _ = (offset, bytes);
            false
        }
    }
    fn read(&mut self, offset: usize, out: &mut [u8]) -> bool {
        #[cfg(test)]
        {
            tests::stage_read(offset, out)
        }
        #[cfg(all(not(test), feature = "ctap"))]
        {
            crate::transport::pke_scratch::read::<P>(offset, out)
        }
        #[cfg(all(not(test), not(feature = "ctap")))]
        {
            let _ = (offset, out);
            false
        }
    }
    fn close(&mut self) {
        #[cfg(test)]
        tests::stage_close();
        #[cfg(all(not(test), feature = "ctap"))]
        crate::transport::pke_scratch::close_acquired::<P>();
    }
}
struct Outcome {
    length: i32,
    info: Option<apdu::CommandInfo>,
    fido: bool,
}
#[cfg(not(test))]
unsafe fn dispatch<P: Provider>(session: &mut Session, buffer: &mut Apdu) -> Outcome {
    use canokey_core::runtime::engine::{InputSource, Reply};
    struct Source<'a, P: Provider> {
        session: &'a mut Session,
        inline: &'a [u8],
        backend: Stager<P>,
        offset: usize,
    }
    impl<P: Provider> InputSource for Source<'_, P> {
        fn read(&mut self, out: &mut [u8]) -> Result<usize, Sw> {
            if !self.session.execution_live() {
                return Err(Sw::UNABLE_TO_PROCESS);
            }
            if !self
                .session
                .request
                .read(self.offset, out, self.inline, &mut self.backend)
                || !self.session.execution_live()
            {
                return Err(Sw::UNABLE_TO_PROCESS);
            }
            self.offset += out.len();
            Ok(out.len())
        }
        fn close(&mut self) -> Result<(), Sw> {
            self.session.request.reset(&mut self.backend);
            // IRQs can cancel while parsing or wiping/releasing PKE. Check
            // after cleanup, including after the last successful source read.
            if self.session.execution_live() {
                Ok(())
            } else {
                Err(Sw::UNABLE_TO_PROCESS)
            }
        }
    }
    let run = |core: &mut crate::Core, p: &mut crate::Platform<'_, P::Backends>| {
        let result = session
            .request
            .finish(buffer, &mut Stager::<P>(core::marker::PhantomData));
        let (reply, info) = match result {
            Ok(()) => {
                let total = session.request.len();
                core.receive_source_with_info(
                    canokey_core::runtime::owners::OWNER_NFC,
                    total,
                    &mut Source::<P> {
                        session,
                        inline: buffer,
                        backend: Stager(core::marker::PhantomData),
                        offset: 0,
                    },
                    p,
                )
            }
            Err(rejection) => {
                let malformed = session.request.is_malformed();
                session
                    .request
                    .reset(&mut Stager::<P>(core::marker::PhantomData));
                if malformed {
                    core.abort_request(canokey_core::runtime::owners::OWNER_NFC, p);
                }
                match rejection {
                    Rejection::Status(sw) => (Reply::Status(sw), None),
                    Rejection::TooLarge => {
                        buffer[..3].copy_from_slice(&[CTAP_REQUEST_TOO_LARGE, 0x90, 0]);
                        return Outcome {
                            length: 3,
                            info: None,
                            fido: false,
                        };
                    }
                }
            }
        };
        let fido = core.fido_selected(p);
        let length = core
            .transmit(reply, &mut buffer[..apdu::SHORT_REPLY_BYTES], p)
            .map_or(-1, |n| i32::try_from(n).unwrap());
        Outcome { length, info, fido }
    };
    // SAFETY: The serialized poller uses the installed Provider. No Io
    // borrow spans Core execution or source reads.
    unsafe { crate::entry::engine::with_core::<P, _>(run) }
}
#[cfg(test)]
unsafe fn dispatch<P: Provider>(session: &mut Session, buffer: &mut Apdu) -> Outcome {
    // SAFETY: The serialized fixture owns the transport and fake controller.
    unsafe { tests::dispatch::<P>(&mut session.request, buffer) }
}
// The private constructors keep the foreground and locked bus capabilities
// non-transferable. A callback receives only a short reborrow of each.
mod state {
    use super::*;
    use core::marker::PhantomData;

    static mut IO: Io = Io::new(0, None);
    static mut SESSION: Session = Session {
        pending: false,
        more: false,
        generation: 0,
        length: 0,
        sent: 0,
        budget: ResponseBudget::new(),
        link: Link::new(),
        request: Request::new(),
        access: ChipAccess(PhantomData),
    };

    pub(super) struct Hardware(PhantomData<*mut ()>);

    impl Hardware {
        pub(super) fn now(&self) -> u32 {
            // SAFETY: The chip callbacks are installed before boot or bus entry.
            unsafe { ck_nfc_io_now() }
        }

        pub(super) fn schedule_wtx(&mut self, enabled: bool) {
            // SAFETY: The IRQ and timer are excluded during a bus operation.
            unsafe {
                if enabled {
                    ck_nfc_io_schedule(Some(timer), wire::WTX_INTERVAL_MS);
                } else {
                    ck_nfc_io_schedule(None, 0);
                }
            }
        }
    }

    /// Boot-only, before GPIO NFC IRQ is enabled. EEPROM delays require SysTick.
    ///
    /// # Safety
    /// Call during boot, before the GPIO NFC IRQ and transport polling can run. SysTick must be available for chip delays.
    #[inline(never)]
    pub unsafe fn ck_nfc_configure() -> i32 {
        use canokey_core::runtime::nfc_provision;
        if nfc_provision::configure_for::<FSC>(&mut Hardware(PhantomData)) {
            0
        } else {
            -1
        }
    }
    /// Boot-only stored NFC disable policy, before GPIO IRQ is enabled.
    ///
    /// # Safety
    /// Call during boot, before the GPIO NFC IRQ and transport polling can run.
    pub unsafe fn ck_nfc_silence() -> i32 {
        if Hardware(PhantomData).write(wire::FM_REG_RESET_SILENCE, &[wire::FM_SILENCE]) {
            0
        } else {
            -1
        }
    }

    // Only the singleton Session owns this token. A second locked borrow
    // through the same token (including inside run) is rejected by Rust.
    pub(super) struct ChipAccess(PhantomData<*mut ()>);

    impl ChipAccess {
        #[inline]
        pub(super) fn with<R>(&mut self, run: impl FnOnce(&mut Io, &mut Hardware) -> R) -> R {
            // SAFETY: The foreground owns the sole token and cannot nest access.
            // IRQ and timer entries use the same mask. Board callbacks do not
            // reenter the driver, and the borrowed Io cannot escape in R.
            unsafe { with_io(run) }
        }
    }

    /// # Safety
    /// The board callbacks must be installed. The caller must hold no Io borrow,
    /// and neither the closure nor chip callbacks may reenter this critical section.
    pub(super) unsafe fn with_io<T>(f: impl FnOnce(&mut Io, &mut Hardware) -> T) -> T {
        // SAFETY: The board mask excludes the chip IRQ and WTX timer. The
        // caller must not nest Io access, including through board callbacks.
        let (mask, io) = unsafe { (ck_nfc_io_lock(), &mut *core::ptr::addr_of_mut!(IO)) };
        let result = f(io, &mut Hardware(PhantomData));
        // SAFETY: Restore the saved mask only after releasing the Io borrow.
        unsafe { ck_nfc_io_unlock(mask) };
        result
    }

    pub(super) struct ApduAccess(PhantomData<*mut ()>);

    impl ApduAccess {
        pub(super) fn frame(&mut self) -> &mut Apdu {
            // SAFETY: NFC owns the complete allocation while this token is
            // live. The exclusive reborrow prevents a concurrent wipe or loan.
            unsafe { &mut *response_buffer().cast::<Apdu>() }
        }

        pub(super) fn clear(&mut self) {
            #[cfg(feature = "usb-ccid")]
            // SAFETY: No loan through this token is live. Also wipe the USB tail.
            unsafe {
                crate::transport::ccid::wipe_shared()
            }
            #[cfg(not(feature = "usb-ccid"))]
            canokey_platform_api::MemoryBackend.wipe(self.frame());
        }
    }

    /// # Safety
    /// Only the serialized foreground may enter with the installed Provider
    /// after USB and its endpoint loans have stopped. No nested session entry.
    #[inline]
    pub(super) unsafe fn with_session<R>(
        run: impl FnOnce(&mut Session, &mut ApduAccess) -> R,
    ) -> R {
        // SAFETY: No IRQ, WTX timer or Core callback accesses SESSION or the
        // shared APDU. Neither reborrow can escape the callback.
        let session = unsafe { &mut *core::ptr::addr_of_mut!(SESSION) };
        run(session, &mut ApduAccess(PhantomData))
    }

    /// # Safety
    /// Only the boot selector may relinquish the frame with both controllers stopped.
    #[cfg(feature = "usb-device")]
    pub(super) unsafe fn release_frame() {
        // SAFETY: Boot owns both controllers. Drop the RF binding before
        // allowing CCID to reuse the storage behind its frame.
        unsafe {
            IO = Io::new(0, None);
            crate::transport::ccid::release_nfc_frame();
        }
    }
}

/// Read the boot latch without borrowing the chip or the foreground session.
pub fn is_nfc() -> u8 {
    u8::from(ACTIVE.load(Relaxed))
}
/// Transport progress for presence waits; the USB or device runtime polls it.
///
/// # Safety
/// Run with NFC board callbacks installed, outside any chip I/O operation.
#[cfg(any(test, feature = "usb-device", feature = "device-runtime"))]
pub unsafe extern "C" fn ck_nfc_progress() -> u8 {
    // SAFETY: The NFC I/O lock protects the IRQ-owned execution flags until the snapshot is read.
    unsafe { with_io(|io, _| io.live() as u8) }
}
/// Consume the user presence established by NFC power-on.
///
/// # Safety
/// Call only on the serialized main loop, with the NFC clock callback installed.
#[cfg(feature = "nfc-presence")]
pub unsafe fn take_up() -> bool {
    // Only the serialized foreground consumes this grant. Clear it before
    // the clock callback can run and do not require an atomic RMW on ARMv6-M.
    if !UP_AVAILABLE.load(Relaxed) {
        return false;
    }
    UP_AVAILABLE.store(false, Relaxed);
    // SAFETY: The foreground installed a millisecond clock at boot.
    unsafe { ck_nfc_io_now() < NFC_UP_LIMIT_MS }
}
///
/// # Safety
/// Call only for the board NFC IRQ with the NFC chip callbacks installed.
pub unsafe fn nfc_handler() {
    let interrupt = |io: &mut Io, chip: &mut Hardware| {
        if ACTIVE.load(Relaxed) {
            io.interrupt(chip.now(), chip);
        } else {
            let _ = chip.read(wire::FM_REG_MAIN_IRQ, &mut [0; wire::FM_IRQ_BYTES]);
        }
    };
    // SAFETY: The board dispatches the chip IRQ outside any existing Io loan.
    unsafe { with_io(interrupt) };
}
unsafe extern "C" fn timer() {
    let timeout = |io: &mut Io, chip: &mut Hardware| {
        if ACTIVE.load(Relaxed) {
            io.wtx_timeout(chip);
            if io.live() {
                chip.schedule_wtx(true);
            }
        }
    };
    // SAFETY: The timer uses the same chip lock as the IRQ and foreground.
    unsafe { with_io(timeout) };
}
/// Boot-only mode latch, before any transport or applet is started.
///
/// # Safety
/// Call during boot, before the GPIO NFC IRQ and transport polling can run.
pub unsafe fn ck_nfc_set_mode(active: u8) {
    let enabled = active != 0;
    #[cfg(feature = "usb-device")]
    if !enabled && ACTIVE.load(Relaxed) {
        // SAFETY: Both controllers are quiescent during boot mode selection.
        unsafe { state::release_frame() };
    }
    ACTIVE.store(enabled, Relaxed);
    #[cfg(feature = "nfc-presence")]
    UP_AVAILABLE.store(enabled, Relaxed);
}
/// Main-loop startup only. Stop USB, if present, before taking the APDU buffer.
///
/// # Safety
/// Use the installed Provider on the serialized main loop during NFC startup.
/// No CCID transaction or loan from a previous NFC session may be live.
pub unsafe fn init<P: Provider>() {
    #[cfg(feature = "usb-device")]
    // SAFETY: Stop USB and release its endpoint loans before taking the APDU.
    unsafe {
        deinit()
    };
    let start = |session: &mut Session, apdu: &mut ApduAccess| {
        session.access.with(|io, chip| {
            chip.schedule_wtx(false);
            ACTIVE.store(true, Relaxed);
            let now = chip.now();
            // End any old binding before taking the sole frame reference.
            *io = Io::new(now, None);
            #[cfg(feature = "usb-device")]
            // SAFETY: USB stopped and the old binding has been removed under the lock.
            let frame = unsafe { crate::transport::ccid::bind_nfc_frame() };
            #[cfg(not(feature = "usb-device"))]
            let frame = {
                static mut NFC_FRAME: [u8; FSC] = [0; FSC];
                // SAFETY: Only this locked startup path binds the frame, after
                // dropping the previous binding and excluding outstanding loans.
                unsafe { &mut *core::ptr::addr_of_mut!(NFC_FRAME) }
            };
            *io = Io::new(now, Some(frame));
            session.generation = 0;
        });
        session.reset_link::<P>(apdu);
        session
            .access
            .with(|io, chip| io.poll(chip.now(), false, chip));
    };
    // SAFETY: NFC is the sole foreground owner and no earlier frame or APDU loan is live.
    unsafe { with_session(start) };
}
// Only init and poll borrow the unique session. Both run on the serialized
// foreground with the installed Provider, while USB and its endpoint loans
// are inactive. No IRQ or Core callback can borrow this state or the APDU.
impl Session {
    fn reset_link<P: Provider>(&mut self, apdu: &mut ApduAccess) {
        self.link.reset();
        apdu.clear();
        self.pending = false;
        self.length = 0;
        self.sent = 0;
        self.more = false;
        self.budget = ResponseBudget::new();
        self.request
            .reset(&mut Stager::<P>(core::marker::PhantomData));
        // SAFETY: The poller resets Core outside any active dispatch.
        unsafe { ck_core_reset::<P>() };
        P::nfc_response_complete();
    }

    #[cfg(not(test))]
    fn execution_live(&mut self) -> bool {
        self.access
            .with(|io, _| io.generation() == self.generation && io.live())
    }

    fn fault(&mut self) {
        self.access.with(|io, _| {
            if io.generation() == self.generation {
                io.fault();
            }
        });
    }

    fn send(&mut self, packet: &Packet) {
        self.access.with(|io, chip| {
            if io.generation() == self.generation && !io.send(packet, chip) {
                io.fault();
            }
        });
    }

    fn execute<P: Provider>(&mut self, apdu: &mut ApduAccess, continuation: Option<&[u8]>) {
        let started = self.access.with(|io, chip| {
            if io.generation() != self.generation || !io.begin_execution() {
                return false;
            }
            chip.schedule_wtx(true);
            true
        });
        if !started {
            return;
        }
        let buffer = apdu.frame();
        use canokey_core::runtime::owners::OWNER_NFC;
        let n = if let Some(input) = continuation {
            let out = &mut buffer[..apdu::SHORT_REPLY_BYTES];
            // SAFETY: GET RESPONSE is a separate local command. Its reply
            // borrows only the short output window; no Core call is active.
            unsafe {
                #[cfg(not(test))]
                {
                    Foreground::<P>::enter(|mut turn| turn.exchange(OWNER_NFC, input, out))
                        .map_or(-1, |n| i32::try_from(n).unwrap())
                }
                #[cfg(test)]
                {
                    tests::exchange(OWNER_NFC, Some(input), input.len(), out)
                }
            }
        } else {
            // SAFETY: The foreground has dropped the I/O lock before Core.
            let outcome = unsafe { dispatch::<P>(self, buffer) };
            self.budget.begin(outcome.info.as_ref(), outcome.fido);
            outcome.length
        };
        self.access.with(|io, chip| {
            let now = chip.now();
            chip.schedule_wtx(false);
            io.computed(now);
        });
        let n = if n < 2 {
            // Transport failure synthesizes SW 0x6F00; no valid Core response exists.
            buffer[..2].copy_from_slice(&[0x6f, 0]);
            2
        } else {
            n as usize
        };
        if n > apdu::SHORT_REPLY_BYTES {
            self.fault();
            return;
        }
        // Retain the reply for RF retransmission but never retain the input tail.
        canokey_platform_api::MemoryBackend.wipe(&mut buffer[n..]);
        self.more = self.budget.consume(n - 2, buffer[n - 2]);
        self.length = u16::try_from(if self.more { n - 2 } else { n }).unwrap();
        self.sent = 0;
        self.pending = true;
    }

    fn next_response<P: Provider>(&mut self, apdu: &mut ApduAccess) {
        if self.sent == usize::from(self.length) && self.more {
            // The existing engine owns response sources and offsets.
            let command = self.budget.continuation();
            self.execute::<P>(apdu, Some(&command));
            return;
        }
        self.send_response(apdu, None);
    }

    fn send_response(&mut self, apdu: &mut ApduAccess, retry: Option<Response>) {
        let send = |io: &mut Io, chip: &mut Hardware| {
            if io.generation() != self.generation {
                return;
            }
            let (response, offset) = if let Some(response) = retry {
                (response, self.sent - usize::from(response.length))
            } else {
                let Ok(response) = self.link.response(
                    usize::from(self.length) - self.sent,
                    self.more,
                    io.tx_frame_limit(FSC),
                ) else {
                    io.fault();
                    return;
                };
                (response, self.sent)
            };
            let buffer = apdu.frame();
            let inf = &buffer[offset..][..usize::from(response.length)];
            if !io.send_response(response, inf, chip) {
                io.fault();
            }
        };
        self.access.with(send);
    }

    // Keep frame loan and request staging locals off the applet execution path.
    #[inline(never)]
    fn receive<P: Provider>(
        &mut self,
        apdu: &mut ApduAccess,
    ) -> Option<Result<Event, canokey_core::runtime::nfc::Error>> {
        // Taking the frame removes the only backing reference from
        // Io before the IRQ mask is lifted. No Io borrow spans staging.
        let frame = self.access.with(|io, _| {
            if io.generation() != self.generation {
                None
            } else {
                io.take_frame()
            }
        })?;
        let event = self.link.receive_with(frame.bytes(), |offset, bytes| {
            if self.request.len() != offset {
                return Err(canokey_core::runtime::nfc::Error::Sequence);
            }
            let buffer = apdu.frame();
            if offset == 0 {
                canokey_platform_api::MemoryBackend.wipe(buffer);
            }
            self.request
                .append(bytes, buffer, &mut Stager::<P>(core::marker::PhantomData));
            Ok(())
        });
        self.access
            .with(|io, _| io.return_frame(frame))
            .then_some(event)
    }

    fn poll<P: Provider>(&mut self, apdu: &mut ApduAccess) {
        let dirty = self.link.dirty() || self.pending;
        let step = |io: &mut Io, chip: &mut Hardware| {
            let now = chip.now();
            // Keep UP expired even after the millisecond clock wraps.
            #[cfg(feature = "nfc-presence")]
            if now >= NFC_UP_LIMIT_MS && UP_AVAILABLE.load(Relaxed) {
                UP_AVAILABLE.store(false, Relaxed);
            }
            let idle = io.poll(now, dirty, chip);
            let generation = io.generation();
            let current = generation == self.generation;
            if idle && current {
                // Keep the I/O lock through the clock switch. A pending IRQ
                // can then restore the active clock before touching the FIFO.
                P::nfc_idle();
            }
            (generation, current && io.take_tx_done())
        };
        let (generation, tx_done) = self.access.with(step);
        if generation != self.generation {
            self.generation = generation;
            self.reset_link::<P>(apdu);
            return;
        }
        if tx_done && let Some(n) = self.link.sent() {
            self.sent += n;
            if !self.more && self.sent == usize::from(self.length) {
                P::nfc_response_complete();
            }
        }
        if self.pending {
            match self.access.with(|io, _| io.complete_execution()) {
                None => return,
                Some(false) => {
                    self.reset_link::<P>(apdu);
                    return;
                }
                Some(true) => {
                    self.pending = false;
                    self.next_response::<P>(apdu);
                    return;
                }
            }
        }
        let Some(event) = self.receive::<P>(apdu) else {
            return;
        };
        match event {
            Ok(Event::Execute(_)) => self.execute::<P>(apdu, None),
            Ok(Event::Send(packet)) => self.send(&packet),
            Ok(Event::RetryResponse(response)) => self.send_response(apdu, Some(response)),
            Ok(Event::NextResponse) => self.next_response::<P>(apdu),
            Ok(Event::Ignored) => self.access.with(|io, _| io.ignored(self.generation)),
            Ok(Event::Deselect) => {
                self.send(&Packet::deselect());
                self.reset_link::<P>(apdu);
            }
            Ok(Event::Waiting(_)) | Err(_) => self.fault(),
        }
    }
}

/// # Safety
/// Run on the serialized main loop with its installed Provider while NFC owns
/// the shared APDU buffer. Callbacks must not reenter polling.
pub unsafe fn poll<P: Provider>() {
    if ACTIVE.load(Relaxed) {
        // SAFETY: NFC owns the shared APDU and the caller serializes session entry.
        unsafe { with_session(Session::poll::<P>) };
    }
}
