// SPDX-License-Identifier: Apache-2.0
//! IRQ-local USB facade. No USB event accesses Core, APDU/HID/CCID parsers or PKE.
//! All exports except init/deinit require the platform IRQ mask. Native packet
//! callbacks publish mailboxes only. No Rust borrow crosses such a callback.
use crate::transport::usb_locked;
#[cfg(test)]
pub(crate) mod tests;
use canokey_protocol::usb::*;
// Two halt bits per endpoint: OUT then IN, including EP0.
const HALT_BITS_PER_ENDPOINT: u8 = 2;
const HALT_PAIR_MASK: u8 = 0x03;
#[inline(always)]
fn halt_bit(ep: u8) -> u8 {
    1 << ((ep & ENDPOINT_NUMBER_MASK) * HALT_BITS_PER_ENDPOINT + (ep >> 7))
}
use canokey_core::runtime::usb::{
    ControlIn, Device, Reply,
    descriptors::{Configuration, Interfaces},
};
const INTERFACES: Interfaces = Interfaces {
    webusb: cfg!(feature = "usb-webusb"),
    hid: cfg!(feature = "usb-hid"),
    keyboard: cfg!(feature = "usb-keyboard"),
};
use crate::sys::ck_usb_dcd_address;
use crate::sys::ck_usb_dcd_close;
use crate::sys::ck_usb_dcd_enable_irq;
use crate::sys::ck_usb_dcd_open;
use crate::sys::ck_usb_dcd_ready;
use crate::sys::ck_usb_dcd_receive;
use crate::sys::ck_usb_dcd_stall;
use crate::sys::ck_usb_dcd_start;
use crate::sys::ck_usb_dcd_stop;
use crate::sys::ck_usb_dcd_write;
use crate::transport::ccid::io::{ck_ccid_packet_out, ck_ccid_packet_reset};
#[cfg(feature = "usb-hid")]
use crate::transport::hid::io::{ck_hid_packet_reset, enqueue as hid_out};
#[cfg(feature = "usb-keyboard")]
use canokey_core::runtime::keyboard::Report;
#[cfg(feature = "usb-keyboard")]
use core::sync::atomic::{AtomicU32, Ordering::Relaxed};
#[derive(Clone, Copy)]
struct Tx {
    bytes: *const u8,
    remaining: u16,
    zlp: bool,
    active: bool,
}
impl Tx {
    const EMPTY: Self = Self {
        bytes: core::ptr::null(),
        remaining: 0,
        zlp: false,
        active: false,
    };
}
#[derive(Clone, Copy, PartialEq)]
enum Phase {
    Idle,
    DataIn,
    StatusOut,
    StatusIn,
    Led,
    #[cfg(feature = "usb-webusb")]
    WebReceive,
    #[cfg(feature = "usb-webusb")]
    WebStatus,
}
const CONFIGURATION: Configuration = Configuration::new(INTERFACES);
// Keep byte-sized IRQ flags in reach of Thumb-1 immediate loads.
#[repr(C)]
struct UsbState {
    // IRQ owns protocol and endpoint flags. Main-loop changes use the USB mask.
    device: Device,
    halted: u8,
    suspended: bool,
    #[cfg(feature = "usb-keyboard")]
    keyboard_since: u32,
    // IRQ owns EP0. Locked WebUSB admission and lifecycle callbacks may also
    // advance or reset the active transfer.
    phase: Phase,
    #[cfg(feature = "usb-webusb")]
    control_web: bool,
    control_source: canokey_core::runtime::usb::bos::Descriptor,
    descriptor_active: bool,
    control_in: ControlIn,
    // IRQ and main loop share lifecycle acknowledgement and IN leases under
    // the USB mask.
    // Only bus/configuration resets close admission for all classes.
    // SET_INTERFACE advances just the affected mailbox's generation.
    global_generation: u32,
    lifecycle: canokey_transport::usb::Lifecycle,
    tx: [Tx; 4],
    control: [u8; CONTROL_BUFFER_BYTES],
    #[cfg(feature = "usb-keyboard")]
    press: Report,
}

static mut USB: UsbState = UsbState {
    device: Device::new(),
    halted: 0,
    suspended: false,
    #[cfg(feature = "usb-keyboard")]
    keyboard_since: 0,
    phase: Phase::Idle,
    #[cfg(feature = "usb-webusb")]
    control_web: false,
    control_source: canokey_core::runtime::usb::bos::Descriptor::Bos,
    descriptor_active: false,
    control_in: ControlIn::new(),
    global_generation: 0,
    lifecycle: canokey_transport::usb::Lifecycle::new(),
    tx: [Tx::EMPTY; 4],
    control: [0; CONTROL_BUFFER_BYTES],
    #[cfg(feature = "usb-keyboard")]
    press: NEUTRAL,
};

// A masked controller entry can make many short state borrows. The token
// carries no reference across a FIFO write, a mailbox notification or an
// EP0 handoff. Callbacks can access their separate transport state only.
mod controller {
    use super::{USB, UsbState};
    use core::marker::PhantomData;

    pub(in crate::transport) struct Bus(PhantomData<*mut ()>);

    /// # Safety
    /// Enter only while serialized by the USB mask or the IRQ dispatcher.
    /// End all USB and WebUSB state loans before a nested masked query.
    /// Driver callbacks must not dispatch USB events synchronously.
    #[inline]
    pub(in crate::transport) unsafe fn enter<R>(run: impl FnOnce(&mut Bus) -> R) -> R {
        run(&mut Bus(PhantomData))
    }

    impl Bus {
        #[inline]
        pub(super) fn state(&mut self) -> &mut UsbState {
            // SAFETY: Only enter constructs Bus. Its exclusive reborrow
            // bounds this loan, and the token cannot leave the callback.
            unsafe { &mut *core::ptr::addr_of_mut!(USB) }
        }
    }
}
pub(super) use controller::{Bus, enter};

// The DCD addresses two banks per pipe. SETUP replaces both banks of
// EP0, while short control reads and CCID timeouts retire only IN.
#[derive(Clone, Copy)]
#[repr(u8)]
enum Pipe {
    Control = 0,
    Keyboard = EP_KEYBOARD,
    Hid = EP_HID,
    Ccid = EP_CCID,
}

impl Pipe {
    const DATA: [Self; 3] = [Self::Keyboard, Self::Hid, Self::Ccid];

    fn enabled(self) -> bool {
        INTERFACES.endpoint(self as u16)
    }
}

impl Bus {
    fn reset_status(&mut self) -> (u32, bool) {
        let state = self.state();
        let generation = state.global_generation;
        (generation, !state.lifecycle.ready(true, generation))
    }

    fn close_in(&mut self, pipe: Pipe) {
        // SAFETY: The masked controller owns this valid IN bank.
        unsafe { ck_usb_dcd_close(pipe as u8 | DIRECTION_IN) }
    }

    fn close_pair(&mut self, pipe: Pipe) {
        // SAFETY: Pipe encodes a valid OUT bank. Stop OUT before retiring IN.
        unsafe { ck_usb_dcd_close(pipe as u8) };
        self.close_in(pipe);
    }

    fn open_in(&mut self, pipe: Pipe) {
        // SAFETY: The masked controller owns this valid IN bank.
        unsafe { ck_usb_dcd_open(pipe as u8 | DIRECTION_IN) }
    }

    fn open_pair(&mut self, pipe: Pipe) {
        // SAFETY: Pipe encodes a valid OUT bank. Open OUT before IN.
        unsafe { ck_usb_dcd_open(pipe as u8) };
        self.open_in(pipe);
    }

    fn rearm(&mut self, pipe: Pipe) {
        // SAFETY: The masked caller has consumed or discarded this OUT packet.
        unsafe { ck_usb_dcd_receive(pipe as u8) }
    }

    fn ready(&mut self) -> bool {
        let state = self.state();
        state
            .lifecycle
            .ready(state.device.configured, state.global_generation)
    }

    fn stall(&mut self) {
        #[cfg(feature = "usb-webusb")]
        if self.state().phase == Phase::WebReceive {
            // A malformed OUT cancels only this command, not a previous SELECT.
            self.web_cancel_command();
        } else if self.state().control_web {
            self.web_reset(false);
            self.state().control_web = false;
        }
        self.state().phase = Phase::Idle;
        // SAFETY: Both EP0 directions are owned by this masked controller.
        unsafe {
            ck_usb_dcd_stall(0, 1);
            ck_usb_dcd_stall(DIRECTION_IN, 1);
        }
    }

    fn status(&mut self, phase: Phase) -> bool {
        self.state().phase = phase;
        // SAFETY: The controller does not read any bytes for a status ZLP.
        if unsafe { ck_usb_dcd_write(DIRECTION_IN, core::ptr::null(), 0) } == 0 {
            self.stall();
            return false;
        }
        true
    }

    fn next_control(&mut self) {
        let state = self.state();
        if let Some((offset, len)) = state.control_in.next_packet() {
            let pointer = if state.descriptor_active {
                state.control_source.read(offset, &mut state.control[..len]);
                state.control.as_ptr()
            } else {
                // A WebUSB response can have a cursor beyond the local
                // control buffer. Never offset the local pointer in that case.
                #[cfg(feature = "usb-webusb")]
                if state.control_web {
                    crate::transport::webusb::pointer(offset)
                } else {
                    state.control[offset..].as_ptr()
                }
                #[cfg(not(feature = "usb-webusb"))]
                state.control[offset..].as_ptr()
            };
            // SAFETY: ControlIn bounds the packet by the selected source
            // and EP0 capacity. The controller copies it before returning.
            if unsafe { ck_usb_dcd_write(DIRECTION_IN, pointer, u16::try_from(len).unwrap()) } == 0
            {
                self.stall();
            }
        } else {
            #[cfg(feature = "usb-webusb")]
            if state.control_web {
                self.web_completed();
                self.state().control_web = false;
            }
            self.state().phase = Phase::StatusOut;
        }
        self.rearm(Pipe::Control);
    }

    fn begin_data_in(&mut self, length: usize, requested: u16, zero_phase: Option<Phase>) {
        if requested == 0
            && let Some(phase) = zero_phase
        {
            self.status(phase);
            return;
        }
        self.state().control_in.begin(length, requested);
        self.state().phase = Phase::DataIn;
        self.next_control();
    }

    fn mailbox_reset(&mut self, ep: u8) {
        let state = self.state();
        state.tx[ep as usize] = Tx::EMPTY;
        if matches!(ep, EP_HID | EP_KEYBOARD) {
            state.device.policy.reset_hid(ep == EP_KEYBOARD);
        }
        state.halted &= !(HALT_PAIR_MASK << (ep * HALT_BITS_PER_ENDPOINT));
        #[cfg(feature = "usb-keyboard")]
        if ep == EP_KEYBOARD {
            canokey_platform_api::MemoryBackend.wipe(&mut state.press);
            KEYBOARD_EPOCH.store(keyboard_epoch().wrapping_add(1), Relaxed);
        }
        // SAFETY: The endpoint has stopped. These callbacks only invalidate
        // their disjoint IRQ mailboxes and do not borrow controller state.
        unsafe {
            match ep {
                EP_CCID => ck_ccid_packet_reset(),
                #[cfg(feature = "usb-hid")]
                EP_HID => ck_hid_packet_reset(),
                _ => (),
            }
        }
    }

    fn reset_pipe(&mut self, pipe: Pipe, enabled: bool, receive: bool) {
        self.close_pair(pipe);
        self.mailbox_reset(pipe as u8);
        if enabled {
            self.open_pair(pipe);
            if receive {
                self.rearm(pipe);
            }
        }
    }

    fn endpoints(&mut self, enabled: bool) {
        #[cfg(feature = "usb-webusb")]
        self.web_reset(true);
        let state = self.state();
        state.global_generation = state.global_generation.wrapping_add(1);
        state.device.configured = false;
        for &pipe in &Pipe::DATA {
            self.reset_pipe(pipe, enabled && pipe.enabled(), false);
        }
        self.state().device.configured = enabled;
        // SAFETY: Mailboxes may fill, but the foreground must finish cleanup first.
        unsafe { ck_usb_dcd_ready(0) };
    }
}

/// A late completion wins until the mask is held. Flush only the IN FIFO,
/// then signal a halt so the host resynchronizes its data toggle on CLEAR_FEATURE.
pub(super) fn abort_ccid_reply(generation: u32, in_flight: bool) -> bool {
    let abort = |bus: &mut Bus| {
        if generation != crate::transport::ccid::io::ck_ccid_io_generation()
            || (in_flight && !bus.state().tx[EP_CCID as usize].active)
        {
            return false;
        }
        bus.close_in(Pipe::Ccid);
        bus.state().tx[EP_CCID as usize] = Tx::EMPTY;
        // SAFETY: IN has stopped, so reset can release its mailbox.
        unsafe { ck_ccid_packet_reset() };
        bus.open_in(Pipe::Ccid);
        bus.state().halted |= halt_bit(EP_CCID_IN);
        // SAFETY: The active controller owns this reopened IN bank.
        unsafe { ck_usb_dcd_stall(EP_CCID_IN, 1) };
        bus.rearm(Pipe::Ccid);
        true
    };
    // SAFETY: The main loop enters under the mask with no controller borrow.
    usb_locked(|| unsafe { enter(abort) })
}

#[cfg(feature = "usb-webusb")]
impl Bus {
    pub(super) fn abort_web_reply(&mut self) {
        if self.state().control_web {
            self.close_in(Pipe::Control);
            self.stall();
        } else {
            self.web_reset(false);
        }
    }
}

#[inline(always)]
fn reset_snapshot<R>(read: impl FnOnce(u32, bool) -> R) -> R {
    usb_locked(|| {
        // SAFETY: The mask excludes reset IRQs. The Bus and its state
        // borrow end before the caller receives the two scalars.
        let (generation, pending) = unsafe { enter(Bus::reset_status) };
        read(generation, pending)
    })
}

pub(super) fn global_reset_pending() -> bool {
    reset_snapshot(|_, pending| pending)
}

pub(crate) fn service_generation() -> u32 {
    reset_snapshot(|generation, _| generation)
}

/// A reset IRQ during main-loop cleanup invalidates the captured generation.
/// Reopen reception only after all cleanup completed without another reset.
pub(crate) fn service_complete(generation: u32) -> bool {
    let complete = |bus: &mut Bus| {
        let state = bus.state();
        let Some(changed) = state
            .lifecycle
            .complete(generation, state.global_generation)
        else {
            return false;
        };
        if changed && state.device.configured {
            for &pipe in &Pipe::DATA {
                let empty = match pipe {
                    Pipe::Ccid => super::ccid::io::ck_ccid_io_pending() == 0,
                    #[cfg(feature = "usb-hid")]
                    Pipe::Hid => super::hid::io::rx_can_accept() != 0,
                    _ => true,
                };
                if empty && pipe.enabled() {
                    bus.rearm(pipe);
                }
            }
            // SAFETY: All configured pipes are ready under the same mask.
            unsafe { ck_usb_dcd_ready(1) };
        }
        true
    };
    // SAFETY: The main loop holds the mask with no controller borrow.
    usb_locked(|| unsafe { enter(complete) })
}
///
/// # Safety
/// Call from the serialized main loop with the board USB driver installed and USB startup quiescent.
pub unsafe fn init() {
    usb_locked(|| {
        // SAFETY: The controller is quiescent and no IRQ can observe
        // partial setup. The driver initializes EP0 without a FIFO flush.
        unsafe {
            ck_usb_dcd_start();
            enter(|bus| {
                bus.bus_reset();
                bus.open_pair(Pipe::Control);
            });
            ck_usb_dcd_enable_irq();
        }
    });
}
///
/// # Safety
/// Call on the serialized main loop with the board USB driver installed.
pub unsafe fn deinit() {
    // SAFETY: Stop traffic before resetting the masked controller.
    usb_locked(|| unsafe {
        ck_usb_dcd_stop();
        enter(Bus::reset);
    });
}
impl Bus {
    // Keep reset and its locals off the normal IN completion path.
    #[inline(never)]
    fn reset(&mut self) {
        self.endpoints(false);
        #[cfg(feature = "usb-webusb")]
        {
            self.state().control_web = false;
        }
        self.state().suspended = false;
        self.close_pair(Pipe::Control);
        self.state().device.reset();
        self.state().phase = Phase::Idle;
        // SAFETY: Software reset restores the default address with EP0 closed.
        unsafe { ck_usb_dcd_address(0) };
        self.open_pair(Pipe::Control);
        self.rearm(Pipe::Control);
    }

    // A hardware reset already stopped the data pipes. Neither FIFO
    // operations nor SET_ADDRESS are valid during this handoff.
    fn bus_reset(&mut self) {
        #[cfg(feature = "usb-webusb")]
        {
            self.web_reset(true);
            self.state().control_web = false;
        }
        // SAFETY: No application packet can be admitted before cleanup.
        unsafe { ck_usb_dcd_ready(0) };
        let state = self.state();
        state.global_generation = state.global_generation.wrapping_add(1);
        for &pipe in &Pipe::DATA {
            self.mailbox_reset(pipe as u8);
        }
        let state = self.state();
        state.suspended = false;
        state.device.reset();
        state.phase = Phase::Idle;
        state.descriptor_active = false;
    }
}
/// Hardware bus reset is already latched. Do not close or reopen EP0.
///
/// # Safety
/// Run in serialized USB dispatch after the controller has processed its reset.
pub unsafe fn ck_usb_bus_reset() {
    // SAFETY: The reset quiesced data endpoints and excludes new events.
    unsafe { enter(Bus::bus_reset) }
}
/// # Safety
/// Call only from masked USB dispatch.
pub unsafe fn ck_usb_suspend() {
    // SAFETY: The IRQ owns the controller.
    unsafe { enter(|bus| bus.state().suspended = true) }
}
/// # Safety
/// Call only from masked USB dispatch.
pub unsafe fn ck_usb_resume() {
    // SAFETY: The IRQ owns the controller.
    unsafe { enter(|bus| bus.state().suspended = false) }
}
/// # Safety
/// Call from masked USB dispatch. The setup packet must be readable for
/// length bytes during the call and disjoint from controller state.
pub unsafe fn ck_usb_setup(bytes: *const u8, length: u16) {
    // Null or malformed packets still supersede the previous control
    // transfer before stalling.
    let packet = if length == 8 {
        // SAFETY: Non-null SETUP data has the validated packet size.
        unsafe { bytes.cast::<[u8; 8]>().as_ref() }
    } else {
        None
    };
    // SAFETY: The IRQ owns the controller, and setup consumes this packet.
    unsafe { enter(|bus| bus.setup(packet)) }
}

impl Bus {
    fn setup(&mut self, packet: Option<&[u8; 8]>) {
        // SETUP supersedes both directions, including an unacknowledged IN.
        self.close_pair(Pipe::Control);
        self.open_pair(Pipe::Control);
        #[cfg(feature = "usb-webusb")]
        self.web_abort_control();
        let state = self.state();
        #[cfg(feature = "usb-webusb")]
        {
            state.control_web = false;
        }
        state.phase = Phase::Idle;
        state.descriptor_active = false;
        let Some(s) = packet.and_then(|p| Setup::decode(p)) else {
            return self.stall();
        };
        #[cfg(feature = "usb-webusb")]
        if state.device.configured
            && s.index == u16::from(INTERFACES.webusb())
            && s.kind & !DIRECTION_IN == VENDOR_INTERFACE_OUT
        {
            return self.web_setup(s);
        }
        let halted = INTERFACES.endpoint(s.index)
            && state.halted & halt_bit(u8::try_from(s.index).unwrap()) != 0;
        let reply = state
            .device
            .setup(&CONFIGURATION, s, halted, &mut state.control);
        match reply {
            Reply::Descriptor(source) => {
                if s.length == 0 {
                    self.status(Phase::StatusIn);
                    return;
                }
                state.control_source = source;
                state.descriptor_active = true;
                self.begin_data_in(source.len(), s.length, Some(Phase::StatusIn));
            }
            Reply::Data(n) => self.begin_data_in(n, s.length, Some(Phase::StatusIn)),
            Reply::Status => {
                #[cfg(feature = "usb-keyboard")]
                if s.kind == CLASS_INTERFACE_OUT
                    && s.request == HID_SET_IDLE
                    && s.index == u16::from(INTERFACES.keyboard())
                {
                    state.keyboard_since = super::usb_io::now();
                }
                self.status(Phase::StatusIn);
            }
            Reply::KeyboardReport => {
                #[cfg(feature = "usb-keyboard")]
                state.control[..KEYBOARD_PACKET_BYTES].copy_from_slice(&state.press);
                #[cfg(not(feature = "usb-keyboard"))]
                state.control[..KEYBOARD_PACKET_BYTES].fill(0);
                self.begin_data_in(KEYBOARD_PACKET_BYTES, s.length, None);
                // The entire report fits in the first synchronous FIFO write.
                const _: () = assert!(KEYBOARD_PACKET_BYTES <= EP0_PACKET_BYTES);
                canokey_platform_api::MemoryBackend
                    .wipe(&mut self.state().control[..KEYBOARD_PACKET_BYTES]);
            }
            Reply::KeyboardLeds => {
                state.control[0] = state.device.policy.leds;
                self.begin_data_in(usize::from(KEYBOARD_LED_BYTES), s.length, None);
            }
            Reply::Abort(sequence) => {
                // Publish only an accepted control half, still under the IRQ mask.
                if self.status(Phase::StatusIn) {
                    super::ccid::io::abort(sequence);
                }
            }
            Reply::Address(address) => {
                state.device.address = address;
                // SAFETY: CIU programs the validated address before the status ZLP.
                unsafe { ck_usb_dcd_address(address) };
                self.status(Phase::StatusIn);
            }
            Reply::Configure(enabled) => {
                if enabled && state.device.configured {
                    // USB 2.0 §9.4.5. Reset HALT and DATA toggles even on
                    // unhalted banks, without discarding a live IN or OUT lease.
                    state.halted = 0;
                    for pipe in Pipe::DATA {
                        if pipe.enabled() {
                            // SAFETY: Both directions are installed and masked.
                            unsafe {
                                ck_usb_dcd_stall(pipe as u8, 0);
                                ck_usb_dcd_stall(pipe as u8 | DIRECTION_IN, 0);
                            }
                        }
                    }
                } else {
                    self.endpoints(enabled);
                }
                self.status(Phase::StatusIn);
            }
            Reply::Interface(index) => {
                #[cfg(feature = "usb-webusb")]
                if index == INTERFACES.webusb() {
                    self.web_reset(false);
                    self.status(Phase::StatusIn);
                    return;
                }
                let pipe = if index == INTERFACES.ccid() {
                    Pipe::Ccid
                } else if INTERFACES.hid && index == INTERFACES.ctap() {
                    Pipe::Hid
                } else if INTERFACES.keyboard && index == INTERFACES.keyboard() {
                    Pipe::Keyboard
                } else {
                    return self.stall();
                };
                let ready = self.ready();
                self.reset_pipe(pipe, true, ready);
                self.status(Phase::StatusIn);
            }
            Reply::Halt(ep, halt) => {
                let bit = halt_bit(ep);
                if halt {
                    state.halted |= bit;
                } else {
                    state.halted &= !bit;
                }
                // SAFETY: Device::setup validated this endpoint.
                unsafe { ck_usb_dcd_stall(ep, halt as u8) };
                self.status(Phase::StatusIn);
            }
            Reply::ReceiveLed => {
                state.phase = Phase::Led;
                self.rearm(Pipe::Control);
            }
            Reply::Stall => self.stall(),
        }
    }

    #[cfg(feature = "usb-webusb")]
    fn web_setup(&mut self, s: Setup) {
        use crate::transport::webusb::Action;
        let ready = self.ready();
        match self.web_request(s, INTERFACES.webusb(), ready) {
            Some(Action::Receive) => {
                self.state().phase = Phase::WebReceive;
                self.rearm(Pipe::Control);
            }
            Some(Action::Send(n)) => {
                self.state().control_web = true;
                self.begin_data_in(n, s.length, Some(Phase::WebStatus));
            }
            Some(Action::Status(value)) => {
                self.state().control[0] = value;
                // A status reply enters DataIn even for a zero request.
                self.begin_data_in(1, s.length, None);
            }
            _ => self.stall(),
        }
    }
}
/// # Safety
/// Call only from masked USB dispatch or under the USB lock.
pub unsafe extern "C" fn ck_usb_configured() -> u8 {
    // SAFETY: The caller serializes this snapshot with configuration events.
    unsafe { enter(|bus| u8::from(bus.state().device.configured)) }
}
pub unsafe fn ck_usb_tx_idle(ep: u8) -> u8 {
    let index = ep & ENDPOINT_NUMBER_MASK;
    // SAFETY: The caller has masked completion events.
    unsafe {
        enter(|bus| {
            u8::from(
                ep & !ENDPOINT_ADDRESS_MASK == 0
                    && index != 0
                    && !bus.state().tx[index as usize].active,
            )
        })
    }
}
const _: () = assert!(KEYBOARD_PACKET_BYTES <= u16::MAX as usize);
const _: () = assert!(DATA_PACKET_BYTES <= u16::MAX as usize);

impl Bus {
    fn transmit(&mut self, ep: u8) -> bool {
        let index = ep & ENDPOINT_NUMBER_MASK;
        // Copy the cursor, never a packet. Release the state borrow before
        // calling the driver and advance only on a successful FIFO write.
        let tx = &self.state().tx[index as usize];
        #[allow(clippy::cast_possible_truncation)]
        let packet_bytes = if index == EP_KEYBOARD {
            KEYBOARD_PACKET_BYTES as u16
        } else {
            DATA_PACKET_BYTES as u16
        };
        let n = tx.remaining.min(packet_bytes);
        let bytes = tx.bytes;
        // SAFETY: submit retains the IN lease through completion. The
        // controller reads exactly n bytes synchronously, none for a ZLP.
        if unsafe { ck_usb_dcd_write(ep | DIRECTION_IN, bytes, n) } == 0 {
            return false;
        }
        if n != 0 {
            let cursor = &mut self.state().tx[index as usize];
            cursor.bytes = cursor.bytes.wrapping_add(usize::from(n));
            cursor.remaining -= n;
        }
        true
    }

    fn submit(&mut self, ep: u8, tx: Tx) -> i32 {
        let index = ep & ENDPOINT_NUMBER_MASK;
        if !self.state().device.configured
            || ep & DIRECTION_IN == 0
            || index == 0
            || !INTERFACES.endpoint(u16::from(ep))
        {
            return -1;
        }
        if !self.ready()
            || self.state().suspended
            || self.state().halted & halt_bit(ep) != 0
            || self.state().tx[index as usize].active
        {
            return 0;
        }
        if tx.remaining != 0 && tx.bytes.is_null() {
            return -1;
        }
        self.state().tx[index as usize] = tx;
        if !self.transmit(ep) {
            self.state().tx[index as usize] = Tx::EMPTY;
            return -1;
        }
        1
    }

    fn complete(&mut self, ep: u8) {
        if ep == 0 || ep == DIRECTION_IN {
            match self.state().phase {
                Phase::DataIn => self.next_control(),
                Phase::StatusIn => self.state().phase = Phase::Idle,
                #[cfg(feature = "usb-webusb")]
                Phase::WebStatus => {
                    self.web_completed();
                    self.state().control_web = false;
                    self.state().phase = Phase::Idle;
                }
                _ => (),
            }
            return;
        }
        if ep & !ENDPOINT_ADDRESS_MASK != 0 || !self.ready() {
            return;
        }
        let state = self.state();
        let tx = &mut state.tx[(ep & ENDPOINT_NUMBER_MASK) as usize];
        if !tx.active {
            return;
        }
        if tx.remaining == 0 {
            if !tx.zlp {
                *tx = Tx::EMPTY;
                #[cfg(feature = "usb-keyboard")]
                if ep == EP_KEYBOARD_IN {
                    self.state().keyboard_since = super::usb_io::now();
                }
                return;
            }
            tx.zlp = false;
        }
        #[cfg(feature = "usb-keyboard")]
        if ep == EP_KEYBOARD_IN {
            // The host acknowledged the press. The cursor owns only NEUTRAL.
            canokey_platform_api::MemoryBackend.wipe(&mut state.press);
        }
        if !self.transmit(ep) {
            self.reset();
        }
    }

    fn receive(&mut self, ep: u8, packet: &[u8]) -> u8 {
        if ep == 0 {
            match self.state().phase {
                Phase::StatusOut | Phase::DataIn if packet.is_empty() => {
                    // Early status OUT ends the IN lease but leaves OUT open.
                    self.close_in(Pipe::Control);
                    self.open_in(Pipe::Control);
                    #[cfg(feature = "usb-webusb")]
                    if self.state().control_web {
                        self.web_abort_control();
                        self.state().control_web = false;
                    }
                    self.state().phase = Phase::Idle;
                }
                #[cfg(feature = "usb-webusb")]
                Phase::WebReceive => {
                    if self.web_queue_packet(packet) {
                        return 0; // Main-loop admission releases the FIFO.
                    }
                    self.stall();
                }
                Phase::Led if packet.len() == usize::from(KEYBOARD_LED_BYTES) => {
                    self.state().device.policy.leds = packet[0] & KEYBOARD_LED_MASK;
                    self.status(Phase::StatusIn);
                }
                _ => self.stall(),
            }
            return 1;
        }
        // A configured bank may already have ACKed the first OUT.
        // Hold its FIFO and copy into the fresh generation's mailbox.
        if !self.state().device.configured {
            return 0;
        }
        match ep {
            EP_CCID if packet.len() <= DATA_PACKET_BYTES => {
                // SAFETY: The validated packet is live until the mailbox copy returns.
                unsafe { ck_ccid_packet_out(packet) }
            }
            #[cfg(feature = "usb-hid")]
            EP_HID => {
                let Ok(report) = packet.try_into() else {
                    return 1;
                };
                hid_out(report);
                0 // Only main-loop consumption releases the FIFO.
            }
            #[cfg(feature = "usb-keyboard")]
            EP_KEYBOARD if packet.len() == usize::from(KEYBOARD_LED_BYTES) => {
                self.state().device.policy.leds = packet[0] & KEYBOARD_LED_MASK;
                1
            }
            _ => 1, // Ignore malformed reports without reading a stale tail.
        }
    }

    #[cfg(feature = "usb-webusb")]
    pub(super) fn web_admission(&mut self, accepted: bool, complete: bool) {
        if self.state().phase != Phase::WebReceive {
            return;
        }
        if !accepted {
            // Refusal must not revoke an APDU grant or reset an active HID command.
            self.state().phase = Phase::Idle;
            return self.stall();
        }
        if complete && !self.status(Phase::StatusIn) {
            // A refused status ZLP cannot authorize execution of the queued OUT.
            self.web_cancel_command();
        }
        self.rearm(Pipe::Control);
    }
}

#[cfg(feature = "usb-keyboard")]
static KEYBOARD_EPOCH: AtomicU32 = AtomicU32::new(0);

#[cfg(feature = "usb-keyboard")]
pub(super) fn keyboard_epoch() -> u32 {
    KEYBOARD_EPOCH.load(Relaxed)
}

#[cfg(feature = "usb-keyboard")]
static NEUTRAL: Report = [0; KEYBOARD_PACKET_BYTES];

#[cfg(feature = "usb-keyboard")]
#[allow(clippy::cast_possible_truncation)] // Checked by the packet size assertion above.
const RELEASE: Tx = Tx {
    bytes: NEUTRAL.as_ptr(),
    remaining: KEYBOARD_PACKET_BYTES as u16,
    active: true,
    zlp: false,
};

#[cfg(feature = "usb-keyboard")]
pub(super) fn send_key(report: &Report, epoch: u32) -> bool {
    let send = |bus: &mut Bus| {
        let press = Tx {
            bytes: report.as_ptr(),
            ..RELEASE
        };
        if epoch != keyboard_epoch() || bus.submit(EP_KEYBOARD_IN, press) != 1 {
            return false;
        }
        // submit copied the single press packet into the FIFO. Only a static
        // release packet may outlive this borrow. GET_REPORT reads a copy.
        let state = bus.state();
        state.tx[EP_KEYBOARD as usize] = RELEASE;
        state.press = *report;
        true
    };
    // SAFETY: The generation check, FIFO write and cursor replacement all
    // precede the first possible completion or reset IRQ.
    usb_locked(|| unsafe { enter(send) })
}

/// Only a neutral report can be idle. An active pair always owns EP1
/// through release and a failed submission leaves the deadline due.
#[cfg(feature = "usb-keyboard")]
pub(super) fn keyboard_idle() {
    let tick = |bus: &mut Bus| {
        let state = bus.state();
        let interval = state.device.policy.keyboard_idle_ms();
        if interval != 0
            && !state.tx[EP_KEYBOARD as usize].active
            && super::usb_io::now().wrapping_sub(state.keyboard_since) >= interval
        {
            bus.submit(EP_KEYBOARD_IN, RELEASE);
        }
    };
    // SAFETY: The mask serializes the deadline and the static IN lease.
    usb_locked(|| unsafe { enter(tick) });
}

/// # Safety
/// Under the USB mask, lend the readable bytes until the last IN (including
/// any ZLP) or endpoint reset. A failed submission retains no bytes.
pub unsafe fn ck_usb_submit(ep: u8, bytes: *const u8, length: u16, zlp: u8) -> i32 {
    let tx = Tx {
        bytes,
        remaining: length,
        zlp: zlp != 0 && length != 0,
        active: true,
    };
    // SAFETY: The masked caller keeps bytes live until IN completes or is aborted.
    unsafe { enter(|bus| bus.submit(ep, tx)) }
}
pub unsafe fn ck_usb_receive(ep: u8) {
    let pipe = match ep {
        EP_CCID => Pipe::Ccid,
        EP_HID => Pipe::Hid,
        EP_KEYBOARD => Pipe::Keyboard,
        _ => return,
    };
    let receive = |bus: &mut Bus| {
        if bus.ready() && pipe.enabled() {
            bus.rearm(pipe);
        }
    };
    // SAFETY: The caller owns the OUT mailbox and masks the controller.
    unsafe { enter(receive) }
}
/// # Safety
/// Call only from serialized USB IRQ dispatch for the completed endpoint.
pub unsafe fn ck_usb_in(ep: u8) {
    // SAFETY: Completion runs with the controller masked.
    unsafe { enter(|bus| bus.complete(ep)) }
}
/// # Safety
/// Call only from serialized USB IRQ dispatch. A non-null RX packet must
/// be readable for length bytes and disjoint from mailbox destinations.
/// Null is valid for zero-length status packets. Other null input is discarded.
pub unsafe fn ck_usb_out(ep: u8, bytes: *const u8, length: u16) -> u8 {
    let packet = if length == 0 {
        &[][..]
    } else if bytes.is_null() {
        return 1; // Drop malformed input without publishing a mailbox.
    } else {
        // SAFETY: The IRQ lends non-null packet bytes for this dispatch.
        unsafe { core::slice::from_raw_parts(bytes, usize::from(length)) }
    };
    // SAFETY: Only serialized IRQ dispatch can deliver an OUT packet.
    unsafe { enter(|bus| bus.receive(ep, packet)) }
}
/// Cooperative progress dispatch is portable policy. Native code only waits
/// one hardware tick before calling this function; no callback enters Core.
#[cfg(test)]
pub unsafe extern "C" fn ck_transport_progress() -> u8 {
    // SAFETY: The serialized main loop services transport progress without borrowing Core.
    unsafe { progress::<crate::callback_provider::CallbackProvider>() }
}

///
/// # Safety
/// Call on the serialized main loop with the installed Provider. Core may already be executing.
pub unsafe fn progress<P: crate::entry::Provider>() -> u8 {
    #[cfg(all(feature = "usb-hid", not(test)))]
    use crate::transport::ccid::presence_progress;
    #[cfg(feature = "usb-hid")]
    #[cfg(not(test))]
    use crate::transport::hid::link::service_progress;
    #[cfg(all(test, feature = "usb-hid"))]
    use tests::{presence_progress, service_progress};
    #[cfg(feature = "nfc")]
    if crate::transport::nfc::is_nfc() != 0 {
        // SAFETY: Progress may inspect chip liveness without entering Core.
        return unsafe { crate::transport::nfc::ck_nfc_progress() };
    }
    #[cfg(feature = "usb-keyboard")]
    keyboard_idle();
    #[cfg(feature = "usb-hid")]
    // SAFETY: Core execution holds no link loan. Only HID execution
    // permits slot-status service, when CCID has no receiver loan.
    if let Some(live) = unsafe { service_progress(|| presence_progress()) } {
        return live;
    }
    #[cfg(feature = "usb-webusb")]
    if let Some(live) = crate::transport::webusb::progress() {
        return live as u8;
    }
    u8::from(crate::transport::ccid::io::live())
}

/// Main-loop settings notification. Only the IRQ-local descriptor snapshot is
/// changed; an in-flight descriptor keeps its captured immutable variant.
///
/// # Safety
/// Call from the serialized settings path while the board USB driver and lock callbacks are installed.
pub unsafe extern "C" fn ck_usb_set_landing(enabled: u8) {
    // SAFETY: The settings callback masks USB while updating the descriptor policy.
    usb_locked(|| unsafe { enter(|bus| bus.state().device.policy.set_landing(enabled != 0)) });
}
