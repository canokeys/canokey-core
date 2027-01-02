// SPDX-License-Identifier: Apache-2.0
//! Link/mailbox behavior; the core integration suite covers CTAP execution.
use super::*;
use crate::transport::hid::io::{ck_hid_packet_reset, out_event, rx_can_accept};
use canokey_protocol::usb::{DATA_PACKET_BYTES, EP_HID, EP_HID_IN};
use core::cell::RefCell;
const CHANNEL: u32 = 0x12345678;
// Initial PING on CHANNEL, big-endian body length 1, payload 0xab.
const PACKET: [u8; DATA_PACKET_BYTES] = {
    let mut packet = [0; DATA_PACKET_BYTES];
    packet[0] = 0x12;
    packet[1] = 0x34;
    packet[2] = 0x56;
    packet[3] = 0x78;
    packet[4] = wire::PING;
    packet[6] = 1;
    packet[7] = 0xab;
    packet
};
#[derive(Default)]
struct Controller {
    now: u32,
    masked: u32,
    reset_on_lock: bool,
    reset_after_idle: bool,
    deliver_after_unlock: bool,
    received: usize,
    resets: usize,
    sent: usize,
    inject: u8,
    reset_during_poll: bool,
    progress_during_poll: bool,
    respond: bool,
    reject_submission: bool,
    idle: bool,
    in_flight: *const u8,
}
fn controller<T>(run: impl FnOnce(&mut Controller) -> T) -> T {
    std::thread_local! {
        static CONTROLLER: RefCell<Controller> = RefCell::new(Controller {
            idle: true,
            ..Controller::default()
        });
    }
    CONTROLLER.with_borrow_mut(run)
}
fn in_flight() -> [u8; DATA_PACKET_BYTES] {
    controller(|c| {
        assert!(!c.idle && !c.in_flight.is_null());
        // SAFETY: The simulated controller holds the full IN packet until
        // completion. Take a snapshot rather than extending that lease.
        unsafe { c.in_flight.cast::<[u8; DATA_PACKET_BYTES]>().read() }
    })
}
pub(crate) fn now() -> u32 {
    controller(|c| c.now)
}
pub(crate) unsafe fn ck_device_delay(ms: i32) {
    controller(|c| c.now += ms as u32);
}
pub(super) fn reset_hid<P: Provider>(_turn: &mut Turn<P>) {
    controller(|c| c.resets += 1);
}
pub(super) fn poll_report<P: Provider>(
    _turn: &mut Turn<P>,
    input: Option<&Report>,
    tick: u32,
    now: u32,
    out: &mut Report,
) -> u8 {
    controller(|c| assert_eq!(now, c.now));
    if let Some(input) = input {
        assert!(tick <= now);
        assert_eq!(input, &PACKET);
        if controller(|c| c.inject == 2) {
            controller(|c| c.inject = 0);
            let mut next = PACKET;
            next[7] ^= 0xff;
            packet(&next);
            assert_eq!(input, &PACKET);
        }
        controller(|c| c.received += 1);
    }
    if controller(|c| core::mem::take(&mut c.inject)) != 0 {
        assert!(input.is_none());
        packet(&PACKET);
    }
    if controller(|c| core::mem::take(&mut c.reset_during_poll)) {
        // SAFETY: The transport fixture serializes this call and owns the fake controller state.
        unsafe { ck_hid_packet_reset() };
    }
    if controller(|c| core::mem::take(&mut c.progress_during_poll)) {
        // Nested progress may submit CONTROL while the command owns OUTGOING.
        out.fill(0x5a);
        let run = || {
            // SAFETY: The foreground has no link loan while the command runs.
            unsafe {
                keepalive(true);
                let mut answered = false;
                assert_eq!(service_progress(|| answered = true), Some(1));
                assert!(answered);
            }
            assert_eq!(in_flight()[4], wire::KEEPALIVE);
            assert_eq!(in_flight()[7], wire::STATUS_UPNEEDED);
            controller(|c| c.idle = true);
        };
        // SAFETY: Polling has released LINK before entering the command.
        unsafe { Turn::enter(|link| link.executing(CHANNEL, run)) };
        assert_eq!(*out, [0x5a; DATA_PACKET_BYTES]);
        return 3;
    }
    if controller(|c| core::mem::take(&mut c.respond)) {
        out.fill(0x5a);
        return 3;
    }
    0
}
pub(crate) unsafe fn ck_usb_dcd_lock() -> u32 {
    let (prior, reset) = controller(|c| {
        (
            core::mem::replace(&mut c.masked, 1),
            core::mem::take(&mut c.reset_on_lock),
        )
    });
    if reset {
        // SAFETY: The transport fixture serializes this call and owns the fake controller state.
        unsafe { ck_hid_packet_reset() };
    }
    prior
}
pub(crate) unsafe fn ck_usb_dcd_unlock(prior: u32) {
    controller(|c| c.masked = prior);
    if prior == 0 && controller(|c| core::mem::take(&mut c.deliver_after_unlock)) {
        // SAFETY: Simulate a local interface reset followed by a fresh OUT
        // immediately after the foreground restores the interrupt mask.
        unsafe { ck_hid_packet_reset() };
        packet(&PACKET);
    }
}
pub(crate) unsafe fn ck_usb_configured() -> u8 {
    1
}
pub(crate) unsafe fn ck_usb_tx_idle(ep: u8) -> u8 {
    assert_eq!(ep, EP_HID_IN);
    u8::from(controller(|c| {
        c.deliver_after_unlock = core::mem::take(&mut c.reset_after_idle);
        c.idle
    }))
}
pub(crate) unsafe fn ck_usb_submit(ep: u8, out: *const u8, length: u16, zlp: u8) -> i32 {
    assert_eq!(ep, EP_HID_IN);
    assert_eq!(zlp, 0);
    assert_eq!(usize::from(length), DATA_PACKET_BYTES);
    controller(|c| {
        assert!(c.idle);
        assert_ne!(c.masked, 0);
        if core::mem::take(&mut c.reject_submission) {
            return 0;
        }
        c.idle = false;
        c.in_flight = out;
        c.sent += 1;
        1
    })
}
pub(crate) unsafe fn ck_usb_receive(ep: u8) {
    assert_eq!(ep, EP_HID);
    controller(|c| assert_ne!(c.masked, 0));
}
fn packet(bytes: &[u8; DATA_PACKET_BYTES]) {
    // SAFETY: The transport fixture serializes this call and owns the fake controller state.
    assert_ne!(unsafe { out_event(bytes.as_ptr()) }, 0);
}
fn poll() {
    // SAFETY: The transport fixture serializes this call and owns the fake controller state.
    unsafe { super::poll::<crate::callback_provider::CallbackProvider>() };
}
fn empty_mailbox() -> bool {
    rx_can_accept() != 0
}

#[test]
fn hid_link_interrupt_leases_progress_and_cancellation() {
    let _guard = crate::TRANSPORT_TEST_LOCK.lock().unwrap();
    // SAFETY: The transport fixture serializes this call and owns the fake controller state.
    unsafe { ck_hid_packet_reset() };
    controller(|c| c.inject = 1);
    poll();
    controller(|c| assert_eq!(c.received, 0));
    assert!(!empty_mailbox());
    poll();
    controller(|c| assert_eq!(c.received, 1));
    assert!(empty_mailbox());
    packet(&PACKET);
    controller(|c| c.respond = true);
    poll();
    controller(|c| assert_eq!(c.sent, 1));
    // SAFETY: The test retains the transport lock across the simulated
    // interrupt, cancellation, and completion sequence.
    unsafe {
        assert_ne!(ck_hid_busy(), 0);
        packet(&PACKET);
        controller(|c| c.now = TransmissionDeadline::TIMEOUT_MS);
        let before = controller(|c| c.resets);
        poll();
        controller(|c| assert_eq!(c.resets, before + 1));
        assert_eq!(ck_hid_busy(), 0);
        controller(|c| assert!(!c.idle));
        assert_eq!(in_flight(), [0x5a; DATA_PACKET_BYTES]);
        poll();
        controller(|c| assert_eq!(c.received, 2));
        controller(|c| assert_eq!(c.resets, before + 1));
        controller(|c| c.idle = true);
        poll();
        controller(|c| assert_eq!(c.received, 3));
        assert_eq!(core::ptr::addr_of!(OUTGOING).read(), [0; DATA_PACKET_BYTES]);
        packet(&PACKET);
        controller(|c| c.respond = true);
        controller(|c| c.reset_during_poll = true);
        poll();
        controller(|c| assert_eq!(c.sent, 1));
        poll();
        assert!(empty_mailbox());
        assert_eq!(ck_hid_busy(), 0);
        packet(&PACKET);
        controller(|c| c.inject = 2);
        poll();
        assert!(!empty_mailbox());
        ck_hid_packet_reset();
        poll();
        Turn::<()>::enter(|turn| turn.begin_execution(CHANNEL));
        keepalive(true);
        assert_ne!(ck_hid_executing(), 0);
        assert_ne!(ck_hid_busy(), 0);
        assert_ne!(ck_hid_progress(), 0);
        assert_eq!(&in_flight()[..4], &CHANNEL.to_be_bytes());
        assert_eq!(
            (in_flight()[4], in_flight()[6], in_flight()[7]),
            (wire::KEEPALIVE, 1, wire::STATUS_UPNEEDED)
        );
        let mut command = [0; DATA_PACKET_BYTES];
        wire::header(&mut command, CHANNEL, wire::CANCEL, 0);
        packet(&command);
        assert_eq!(ck_hid_progress(), 0);
        assert_eq!(
            (in_flight()[4], in_flight()[7]),
            (wire::KEEPALIVE, wire::STATUS_UPNEEDED)
        );
        controller(|c| c.idle = true);
        Turn::enter(Turn::end_execution);
        assert_eq!(ck_hid_executing(), 0);
        Turn::<()>::enter(|turn| turn.begin_execution(CHANNEL));
        command[0] = 0x87; // Foreign channel with the same low 24 bits.
        packet(&command);
        assert_ne!(ck_hid_progress(), 0);
        assert_eq!(
            (in_flight()[0], in_flight()[4], in_flight()[7]),
            (0x87, wire::ERROR, Error::Busy as u8)
        );
        controller(|c| c.idle = true);
        wire::header(&mut command, CHANNEL, wire::INIT, 8);
        packet(&command);
        assert_eq!(ck_hid_progress(), 0);
        assert!(!empty_mailbox());
        Turn::enter(Turn::end_execution);
        ck_hid_packet_reset();
        poll();
        Turn::<()>::enter(|turn| turn.begin_execution(CHANNEL));
        assert_ne!(ck_hid_progress(), 0);
        Turn::enter(Turn::end_execution);
        controller(|c| assert!(!c.idle));
        assert_eq!(
            (in_flight()[4], in_flight()[7]),
            (wire::KEEPALIVE, wire::STATUS_PROCESSING)
        );
        assert_eq!(ck_hid_executing(), 0);
        controller(|c| c.idle = true);
        ck_hid_packet_reset();
        poll();
        packet(&PACKET);
        controller(|c| c.respond = true);
        poll();
        controller(|c| c.idle = true);
        poll();
        assert_eq!(ck_hid_busy(), 0);
        assert_eq!(core::ptr::addr_of!(OUTGOING).read(), [0; DATA_PACKET_BYTES]);
        packet(&PACKET);
        let sent = controller(|c| c.sent);
        controller(|c| c.reset_on_lock = true);
        controller(|c| c.respond = true);
        poll();
        controller(|c| assert_eq!(c.sent, sent));
        controller(|c| assert_eq!(c.masked, 0));
        poll();
        ck_hid_packet_reset();
        let received = controller(|c| c.received);
        packet(&PACKET);
        poll();
        controller(|c| assert_eq!(c.received, received + 1));
        controller(|c| c.idle = true);
        ck_hid_packet_reset();
        poll();
        let received = controller(|c| c.received);
        // A reset between the idle query and header inspection must leave
        // the first report of the new epoch for normal polling.
        controller(|c| c.reset_after_idle = true);
        assert_eq!(service_progress(|| unreachable!()), None);
        assert!(!empty_mailbox());
        poll();
        assert!(empty_mailbox());
        controller(|c| assert_eq!(c.received, received + 1));
        let received = controller(|c| c.received);
        let resets = controller(|c| c.resets);
        let mut competing = [0; DATA_PACKET_BYTES];
        wire::header(&mut competing, CHANNEL, wire::CBOR, 1)[0] = 4;
        packet(&competing);
        assert_eq!(service_progress(|| unreachable!()), None);
        controller(|c| assert!(!c.idle));
        assert_eq!(
            (in_flight()[4], in_flight()[7]),
            (wire::ERROR, Error::Busy as u8)
        );
        assert_eq!(&in_flight()[..4], &competing[..4]);
        controller(|c| assert_eq!(c.received, received));
        controller(|c| assert_eq!(c.resets, resets));
        assert_eq!(ck_hid_executing(), 0);
        let saved = in_flight();
        wire::header(&mut competing, CHANNEL, wire::INIT, 8);
        packet(&competing);
        assert_eq!(service_progress(|| unreachable!()), None);
        assert_eq!(in_flight(), saved);
        assert!(!empty_mailbox());
        controller(|c| c.idle = true);
        assert_eq!(service_progress(|| unreachable!()), None);
        assert_eq!(in_flight()[7], Error::Busy as u8);
        assert!(empty_mailbox());
        controller(|c| c.idle = true);
        wire::header(&mut competing, CHANNEL, wire::CANCEL, 0);
        let sent = controller(|c| c.sent);
        packet(&competing);
        assert_eq!(service_progress(|| unreachable!()), None);
        controller(|c| assert_eq!(c.sent, sent));
        assert!(empty_mailbox());
        wire::header(&mut competing, 0, wire::PING, 0);
        packet(&competing);
        assert_eq!(service_progress(|| unreachable!()), None);
        assert_eq!(in_flight()[7], Error::Channel as u8);
        controller(|c| c.idle = true);
        ck_hid_packet_reset();
        assert_eq!(service_progress(|| unreachable!()), None);
        controller(|c| assert_eq!(c.resets, resets));
        poll();
        controller(|c| {
            c.masked = 1;
            c.progress_during_poll = true;
        });
        poll();
        controller(|c| assert_eq!(c.masked, 1));
        assert_eq!(in_flight(), [0x5a; DATA_PACKET_BYTES]);
        assert_eq!(ck_hid_executing(), 0);
        assert_ne!(ck_hid_busy(), 0);
    }
}

#[test]
fn rejected_submission_wipes_the_report_and_releases_the_command() {
    let _guard = crate::TRANSPORT_TEST_LOCK.lock().unwrap();
    controller(|c| {
        *c = Controller {
            idle: true,
            ..Controller::default()
        };
    });
    // SAFETY: The fixture owns the foreground and the stopped endpoint.
    unsafe { ck_hid_packet_reset() };
    poll();
    packet(&PACKET);
    let before = controller(|c| {
        c.respond = true;
        c.reject_submission = true;
        c.resets
    });
    poll();
    controller(|c| {
        assert!(c.idle);
        assert!(c.in_flight.is_null());
        assert!(!c.reject_submission);
        assert_eq!(c.resets, before + 1);
        assert_eq!(c.sent, 0);
    });
    // SAFETY: Submission failed without taking an IN loan. Poll has returned.
    unsafe {
        assert_eq!(ck_hid_busy(), 0);
        assert_eq!(core::ptr::addr_of!(OUTGOING).read(), [0; DATA_PACKET_BYTES]);
    }
}
