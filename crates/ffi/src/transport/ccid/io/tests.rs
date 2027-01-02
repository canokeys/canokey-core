// SPDX-License-Identifier: Apache-2.0
//! Asynchronous controller substitute for the real CCID facade and core.
#![allow(dead_code)] // Other feature profiles compile the substitute without this scenario.
use super::*;
use canokey_protocol::ccid::{DATA as DATA_BLOCK, POWER_ON, TRANSFER};
use core::cell::RefCell;

const EXTENSION_INTERVAL: u16 = 500;
// CCID headers: slot 0, sequence 0x56/0x57, body length in little endian.
const POWER: [u8; 10] = [POWER_ON, 0, 0, 0, 0, 0, 0x56, 0, 0, 0];
// XfrBlock carrying an empty-AID SELECT APDU.
const SELECT: [u8; 15] = [TRANSFER, 5, 0, 0, 0, 0, 0x57, 0, 0, 0, 0, 0xa4, 4, 0, 0];
// DataBlock time extension, sequence 0x56, multiplier 1.
const EXTENSION: [u8; 10] = [DATA_BLOCK, 0, 0, 0, 0, 0, 0x56, 0x80, 1, 0];

struct Controller {
    configured: bool,
    busy: bool,
    zlp: bool,
    now: u32,
    masked: u32,
    tx: *const u8,
    length: usize,
    saved: [u8; 300],
    submissions: usize,
    timer: Option<unsafe extern "C" fn()>,
    interval: u16,
    reset_on_lock: bool,
    power_on_lock: bool,
    fail: bool,
}
fn controller<T>(run: impl FnOnce(&mut Controller) -> T) -> T {
    const INITIAL: Controller = Controller {
        configured: false,
        busy: false,
        zlp: false,
        now: 0,
        masked: 0,
        tx: core::ptr::null(),
        length: 0,
        saved: [0; 300],
        submissions: 0,
        timer: None,
        interval: 0,
        reset_on_lock: false,
        power_on_lock: false,
        fail: false,
    };
    std::thread_local! {
        static CONTROLLER: RefCell<Controller> = const { RefCell::new(INITIAL) };
    }
    CONTROLLER.with_borrow_mut(run)
}
fn hardware_reset() {
    controller(|c| {
        c.tx = core::ptr::null();
        c.length = 0;
        c.configured = false;
        c.busy = false;
        c.zlp = false;
    });
    // SAFETY: The transport fixture serializes this call and owns the fake controller state.
    unsafe { ck_ccid_packet_reset() };
}
pub(crate) unsafe fn ck_usb_dcd_lock() -> u32 {
    let (prior, reset, power) = controller(|c| {
        (
            core::mem::replace(&mut c.masked, 1),
            core::mem::take(&mut c.reset_on_lock),
            core::mem::take(&mut c.power_on_lock),
        )
    });
    if reset {
        hardware_reset();
    }
    if power {
        controller(|c| c.configured = true);
        // SAFETY: Inject the packet immediately before foreground lock acquisition.
        unsafe { ck_ccid_packet_out(&POWER) };
    }
    prior
}
pub(crate) unsafe fn ck_usb_dcd_unlock(prior: u32) {
    controller(|c| c.masked = prior);
}
pub(crate) fn now() -> u32 {
    controller(|c| c.now)
}
pub(crate) unsafe fn ck_timer_set_timeout(next: Option<unsafe extern "C" fn()>, ms: u16) {
    controller(|c| {
        c.timer = next;
        c.interval = ms;
    })
}
pub(crate) unsafe fn ck_usb_configured() -> u8 {
    u8::from(controller(|c| c.configured))
}
pub(crate) unsafe fn ck_usb_tx_idle(ep: u8) -> u8 {
    assert_eq!(ep, EP_CCID_IN);
    u8::from(!controller(|c| c.busy))
}
pub(crate) unsafe fn ck_usb_receive(ep: u8) {
    assert_eq!(ep, EP_CCID);
    controller(|c| assert_ne!(c.masked, 0));
}
pub(crate) unsafe fn ck_usb_submit(ep: u8, bytes: *const u8, length: u16, zlp: u8) -> i32 {
    assert_eq!(ep, EP_CCID_IN);
    controller(|c| {
        assert_ne!(c.masked, 0);
        let length = usize::from(length);
        assert!(length <= c.saved.len());
        if !c.configured || c.fail {
            return -1;
        }
        if c.busy {
            return 0;
        }
        c.busy = true;
        c.zlp = zlp != 0;
        c.tx = bytes;
        c.length = length;
        if length != 0 {
            // SAFETY: The fixture caller supplies a live buffer for the ABI byte count.
            c.saved[..length]
                .copy_from_slice(unsafe { core::slice::from_raw_parts(bytes, length) });
        }
        c.submissions += 1;
        1
    })
}
fn complete() {
    controller(|c| {
        if c.length != 0 {
            assert_eq!(
                // SAFETY: The fixture caller supplies a live buffer for the ABI byte count.
                unsafe { core::slice::from_raw_parts(c.tx, c.length) },
                &c.saved[..c.length]
            );
        }
        c.tx = core::ptr::null();
        c.length = 0;
        if c.zlp {
            c.zlp = false;
        } else {
            c.busy = false;
        }
    })
}
fn fire() {
    let callback = controller(|c| {
        assert_eq!(c.interval, EXTENSION_INTERVAL);
        c.now += u32::from(EXTENSION_INTERVAL);
        c.masked = 1;
        c.timer.take().unwrap()
    });
    // SAFETY: The fixture invokes the callback it captured from the device timer registration.
    unsafe { callback() };
    controller(|c| {
        assert_eq!(c.masked, 1);
        c.masked = 0;
    });
}
fn packet(bytes: &[u8]) {
    assert_eq!(ck_ccid_io_pending(), 0);
    assert!(bytes.len() <= 64);
    controller(|c| c.masked = 1);
    // SAFETY: The transport fixture serializes this call and owns the fake controller state.
    let result = unsafe { ck_ccid_packet_out(bytes) };
    controller(|c| c.masked = 0);
    assert_eq!(result, u8::from(bytes.is_empty()));
}
fn poll() {
    // SAFETY: The test holds TRANSPORT_TEST_LOCK and ends each controller
    // borrow before entering the foreground CCID poller.
    unsafe { crate::transport::ccid::poll::<crate::callback_provider::CallbackProvider>() };
}
fn configure() {
    hardware_reset();
    controller(|c| c.configured = true);
    poll();
}
fn normal_exchange() {
    packet(&POWER[..3]);
    poll();
    packet(&POWER[3..]);
    poll();
    controller(|c| {
        assert_eq!(c.length, 27);
        assert_eq!((c.saved[0], c.saved[6], c.saved[7]), (DATA_BLOCK, 0x56, 0));
    });
    packet(&SELECT);
    poll();
    assert_ne!(ck_ccid_io_pending(), 0);
    complete();
    poll();
    assert_eq!(ck_ccid_io_pending(), 0);
    controller(|c| {
        assert_eq!(c.length, 12);
        assert_eq!((c.saved[0], c.saved[6], c.saved[7]), (DATA_BLOCK, 0x57, 0));
        assert!(c.timer.is_none());
    });
    complete();
    poll();
}

fn reset_before_exchange() {
    use super::super::{Foreground, Platform, Transport};
    use crate::callback_provider::CallbackProvider;

    // SAFETY: The fixture owns the idle controller and no Core borrow is live.
    unsafe {
        Foreground::<CallbackProvider>::enter(|turn| {
            let mut backend = Platform {
                generation: ck_ccid_io_generation(),
                turn,
            };
            let mut command = Transport::new();
            command.receive_at(&SELECT, now(), &mut backend);
            command.prepare(false, &mut backend);
            assert!(command.needs_apdu_buffer());
            // The first mask after commit arms the extension timer. Inject
            // a reset and a new-generation OUT just before taking that mask.
            controller(|c| {
                c.reset_on_lock = true;
                c.power_on_lock = true;
            });
            let mut reply = [0; super::super::RESPONSE_BYTES];
            command.execute(false, &mut backend, &mut reply);
            assert_eq!(reply[8], canokey_protocol::ccid::HARDWARE);
        });
    }
    poll();
    assert_eq!(ck_ccid_io_pending(), 1);
    poll();
    controller(|c| assert_eq!(c.saved[6], POWER[6]));
    complete();
    poll();
}

fn arrivals_during_poll() {
    // A packet published after the pending snapshot waits for the next turn.
    controller(|c| c.power_on_lock = true);
    poll();
    assert_eq!(ck_ccid_io_pending(), 1);
    controller(|c| assert!(!c.busy));
    poll();
    controller(|c| assert_eq!(c.saved[6], POWER[6]));
    complete();
    poll();

    // A reset replaces a pending transfer with a new generation's power
    // request. Neither this poll nor reset service may take that packet.
    packet(&SELECT);
    let epoch = ck_ccid_io_generation();
    controller(|c| {
        c.reset_on_lock = true;
        c.power_on_lock = true;
    });
    poll();
    assert_ne!(ck_ccid_io_generation(), epoch);
    assert_eq!(ck_ccid_io_pending(), 1);
    poll();
    assert_eq!(ck_ccid_io_pending(), 1);
    controller(|c| assert!(!c.busy));
    poll();
    controller(|c| assert_eq!((c.length, c.saved[6]), (27, POWER[6])));
    complete();
    poll();
}

fn progress() {
    // SAFETY: This fixture simulates HID progress outside any CCID borrow.
    unsafe { super::super::presence_progress() };
}

fn presence_only_services_status() {
    use canokey_protocol::ccid::{SLOT_STATUS, STATUS};
    let status = [SLOT_STATUS, 0, 0, 0, 0, 0, 0x72, 0, 0, 0];
    let mut malformed = status;
    malformed[1] = 1;
    for request in [&POWER[..], &SELECT, &status[..3], &malformed] {
        packet(request);
        progress();
        assert_eq!(ck_ccid_io_pending(), 1);
        controller(|c| assert!(!c.busy));
        configure();
    }

    // Reset on the submission mask, after the slot status was encoded.
    // The old reply must stay off the new endpoint.
    let epoch = ck_ccid_io_generation();
    let mut command = super::super::Transport::new();
    // SAFETY: The fixture has an idle receiver and no outstanding IN.
    let control = unsafe { &mut *core::ptr::addr_of_mut!(super::super::CONTROL_RESPONSE) };
    assert!(command.queue_slot_status(&status, now(), control));
    controller(|c| c.reset_on_lock = true);
    submit_reply(epoch, &mut command, control);
    assert_ne!(epoch, ck_ccid_io_generation());
    assert!(!command.in_flight());
    controller(|c| assert!(!c.busy));
    configure();

    // A rejected IN must retry the same control reply. Keep the next power
    // command queued even after completion and leave foreign APDU bytes alone.
    // SAFETY: The previous reset released all endpoint loans.
    unsafe { (*super::super::response_buffer())[0] = 0xa5 };
    packet(&status);
    controller(|c| c.fail = true);
    progress();
    assert_eq!(ck_ccid_io_pending(), 0);
    controller(|c| c.fail = false);
    packet(&POWER);
    progress();
    controller(|c| {
        assert_eq!(
            (c.length, c.saved[0], c.saved[6]),
            (HEADER, STATUS, status[6])
        )
    });
    progress();
    complete();
    progress();
    assert_eq!(ck_ccid_io_pending(), 1);
    // SAFETY: Progress used only the independent control buffer.
    assert_eq!(unsafe { (*super::super::response_buffer())[0] }, 0xa5);
    configure();
}

fn receive_deadlines() {
    use canokey_protocol::ccid::{BAD_LENGTH, COMMAND_FAILED, HEADER};
    // Expire a header without invoking power/reset or publishing a reply.
    packet(&POWER[..3]);
    poll();
    controller(|c| c.now = c.now.wrapping_add(2000));
    poll();
    controller(|c| assert_eq!(c.length, 0));
    normal_exchange();

    // A continuation arrives in the mailbox before the deadline. The loop
    // runs later: admission must use arrival time before servicing loop time.
    packet(&SELECT[..12]);
    poll();
    controller(|c| c.now = c.now.wrapping_add(1999));
    packet(&SELECT[12..]);
    controller(|c| c.now = c.now.wrapping_add(2));
    poll();
    controller(|c| {
        assert_eq!(c.length, 12);
        assert_eq!(c.saved[8], canokey_protocol::ccid::SUCCESS_ERROR);
    });
    complete();
    poll();

    // The deadline aborts execution; the error waits for the declared drain.
    packet(&SELECT[..12]);
    poll();
    controller(|c| c.now = c.now.wrapping_add(2000));
    poll();
    controller(|c| assert_eq!(c.length, 0));
    packet(&SELECT[12..]);
    poll();
    controller(|c| {
        assert_eq!(c.length, HEADER);
        assert_eq!(&c.saved[7..9], &[COMMAND_FAILED, BAD_LENGTH]);
    });
    complete();
    poll();
    normal_exchange();
}

#[cfg(not(any(
    feature = "admin",
    feature = "pass",
    feature = "oath",
    feature = "ctap",
    feature = "piv",
    feature = "openpgp",
    feature = "ndef"
)))]
#[test]
fn ccid_controller_leases_timer_reset_and_fragmentation() {
    let _guard = crate::TRANSPORT_TEST_LOCK.lock().unwrap();
    configure();
    normal_exchange();
    receive_deadlines();
    arrivals_during_poll();
    reset_before_exchange();
    presence_only_services_status();
    // Even a rejected VERIFY contains plaintext before applet dispatch.
    let verify = [
        TRANSFER, 13, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0x20, 0, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8,
    ];
    packet(&verify);
    poll();
    // SAFETY: The foreground released the mailbox before returning from poll.
    let cleared = unsafe { core::ptr::addr_of!(RX).read() };
    assert_eq!(cleared, [0; DATA_PACKET_BYTES]);
    controller(|c| assert!(c.length >= 12));
    complete();
    poll();
    // SAFETY: Hardware has completed IN and the foreground retired the lease.
    let released = unsafe { super::super::response_buffer().read() };
    assert!(released.iter().all(|&b| b == 0));

    // A queued OUT packet has no claim on a foreign shared response.
    // SAFETY: The simulated foreign owner has the idle allocation.
    unsafe { (*super::super::response_buffer())[0] = 0xa5 };
    packet(&verify);
    configure();
    // SAFETY: Reconfiguration stopped both endpoints before clearing RX.
    let cleared = unsafe { core::ptr::addr_of!(RX).read() };
    assert_eq!(cleared, [0; DATA_PACKET_BYTES]);
    // SAFETY: No CCID IN has started since reset.
    assert_eq!(unsafe { (*super::super::response_buffer())[0] }, 0xa5);
    // In contrast, a reset must revoke CCID's own in-flight reply.
    packet(&verify);
    poll();
    controller(|c| assert!(c.busy));
    configure();
    // SAFETY: Reconfiguration released the old IN lease.
    assert_eq!(unsafe { (*super::super::response_buffer())[0] }, 0);
    packet(&[]);
    poll();
    extension_and_completion();
    reset_during_submission();
}

pub(super) fn tx_idle(ep: u8) -> bool {
    // SAFETY: This standalone fixture has its own masked CCID controller.
    usb_locked(|| unsafe { ck_usb_tx_idle(ep) != 0 })
}

fn submit(epoch: u32, packet: &'static [u8], zlp: bool) -> i32 {
    let n = u16::try_from(packet.len()).unwrap();
    // SAFETY: Static test bytes outlive every asynchronous endpoint lease.
    if_current(epoch, || unsafe {
        ck_usb_submit(EP_CCID_IN, packet.as_ptr(), n, u8::from(zlp))
    })
    .unwrap_or(-1)
}

static FINAL_PACKET: [u8; DATA_PACKET_BYTES] = {
    let mut bytes = [0; DATA_PACKET_BYTES];
    bytes[0] = DATA_BLOCK;
    bytes
};

fn extension_and_completion() {
    assert!(idle());
    let epoch = ck_ccid_io_generation();
    // SAFETY: The serialized fixture owns the active timer and endpoint.
    unsafe { ck_ccid_io_arm(epoch, &EXTENSION, EXTENSION_INTERVAL) };
    controller(|c| assert!(c.timer.is_some()));
    assert!(live());
    fire();
    controller(|c| assert_eq!(c.length, EXTENSION.len()));
    controller(|c| assert_eq!(&c.saved[..EXTENSION.len()], &EXTENSION));
    let sent = controller(|c| c.submissions);
    fire();
    controller(|c| assert_eq!(c.submissions, sent));
    // SAFETY: Re-arming while busy must preserve the retained extension.
    unsafe { ck_ccid_io_arm(epoch, &[0xff; HEADER], EXTENSION_INTERVAL) };
    controller(|c| {
        assert_eq!(c.length, EXTENSION.len());
        // SAFETY: The fixture has not yet signalled completion.
        let retained = unsafe { core::slice::from_raw_parts(c.tx, c.length) };
        assert_eq!(retained, &EXTENSION);
    });
    // SAFETY: The serialized foreground owns the running timer.
    unsafe { ck_ccid_io_disarm() };
    controller(|c| assert!(c.timer.is_none()));
    assert!(!live());
    assert_eq!(submit(epoch, &FINAL_PACKET, true), 0);
    complete();
    assert_eq!(submit(epoch, &FINAL_PACKET, true), 1);
    assert!(!idle());
    complete();
    assert!(!idle());
    controller(|c| assert_eq!(c.length, 0));
    complete();
    assert!(idle());
}

fn reset_during_submission() {
    let epoch = ck_ccid_io_generation();
    controller(|c| c.masked = 1);
    assert_eq!(submit(epoch, &FINAL_PACKET[..12], false), 1);
    controller(|c| assert_eq!(c.masked, 1));
    controller(|c| c.masked = 0);
    complete();
    controller(|c| c.fail = true);
    assert_eq!(submit(epoch, &FINAL_PACKET[..12], false), -1);
    assert!(idle());
    controller(|c| c.fail = false);
    controller(|c| c.reset_on_lock = true);
    assert_eq!(submit(epoch, &FINAL_PACKET[..12], false), -1);
    controller(|c| assert!(c.timer.is_none()));
    assert_ne!(ck_ccid_io_generation(), epoch);
    configure();
    normal_exchange();
    hardware_reset();
    controller(|c| c.configured = true);
    packet(&POWER);
    poll();
    assert_ne!(ck_ccid_io_pending(), 0);
    poll();
    controller(|c| assert_eq!(c.length, 27));
    complete();
    poll();
    packet(&POWER);
    poll();
    controller(|c| c.now += 2000);
    poll();
    assert!(!idle());
    complete();
    poll();
    let epoch = ck_ccid_io_generation();
    configure();
    packet(&POWER);
    let mut out = [0; DATA_PACKET_BYTES];
    let mut tick = 0;
    // SAFETY: The serialized fixture checks that an old epoch cannot claim RX.
    let stale = unsafe { ck_ccid_io_take(epoch, &mut out, &mut tick) };
    assert_eq!(stale, None);
    assert_ne!(ck_ccid_io_pending(), 0);
    poll();
    complete();
    poll();
}
