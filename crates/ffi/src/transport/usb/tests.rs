// SPDX-License-Identifier: Apache-2.0
//! Actual USB/mailbox/handoff code with asynchronous hardware FIFOs.
use super::*;
use crate::transport::ccid::io::*;
use core::cell::RefCell;

const ADDRESS: u8 = 17;
const EXTENSION_INTERVAL: u16 = 500;
const CONTROL_IN_EP: u8 = 0x80;
const DEVICE_DESCRIPTOR: u16 = 0x0100;
const CONFIGURATION_DESCRIPTOR: u16 = 0x0200;
const DESCRIPTOR_STRING: u8 = 0x03;
const LANGUAGE_EN_US: u16 = 0x0409;
#[cfg(any(feature = "usb-hid", feature = "usb-keyboard"))]
const REPORT_DESCRIPTOR: u16 = 0x2200;
// Empty-AID SELECT, the short APDU used by the WebUSB policy substitute.
#[cfg(feature = "usb-webusb")]
const SELECT: [u8; 5] = [0, 0xa4, 4, 0, 0];

struct Controller {
    masked: u32,
    now: u32,
    address: u8,
    ready: bool,
    opened: [bool; 8],
    ep0_changes: usize,
    data_opens: usize,
    halted: [bool; 8],
    stall_writes: [usize; 8],
    pending: [bool; 4],
    packets: [[u8; 64]; 4],
    lengths: [usize; 4],
    submissions: [usize; 4],
    receives: [usize; 4],
    timer: Option<unsafe extern "C" fn()>,
    interval: u16,
    fail: bool,
    #[cfg(feature = "usb-hid")]
    foreign_progress: usize,
}
fn controller<T>(run: impl FnOnce(&mut Controller) -> T) -> T {
    const INITIAL: Controller = Controller {
        masked: 0,
        now: 0,
        address: 0,
        ready: false,
        opened: [false; 8],
        ep0_changes: 0,
        data_opens: 0,
        halted: [false; 8],
        stall_writes: [0; 8],
        pending: [false; 4],
        packets: [[0; 64]; 4],
        lengths: [0; 4],
        submissions: [0; 4],
        receives: [0; 4],
        timer: None,
        interval: 0,
        fail: false,
        #[cfg(feature = "usb-hid")]
        foreign_progress: 0,
    };
    std::thread_local! {
        static CONTROLLER: RefCell<Controller> = const { RefCell::new(INITIAL) };
    }
    CONTROLLER.with_borrow_mut(run)
}
#[test]
fn nested_mask_restores_the_outer_state() {
    for prior in [0, 1] {
        controller(|c| c.masked = prior);
        usb_locked(|| {
            usb_locked(|| controller(|c| assert_eq!(c.masked, 1)));
            controller(|c| assert_eq!(c.masked, 1));
        });
        controller(|c| assert_eq!(c.masked, prior));
    }
}

fn endpoint(ep: u8) -> usize {
    usize::from(ep & ENDPOINT_NUMBER_MASK)
}
fn direction(ep: u8) -> usize {
    endpoint(ep) * 2 + usize::from(ep >> 7)
}
pub(crate) unsafe fn ck_usb_dcd_lock() -> u32 {
    controller(|c| core::mem::replace(&mut c.masked, 1))
}
pub(crate) unsafe fn ck_usb_dcd_unlock(prior: u32) {
    controller(|c| c.masked = prior);
}
pub(crate) unsafe fn ck_platform_now() -> u32 {
    controller(|c| c.now)
}
pub(crate) unsafe fn ck_timer_set_timeout(next: Option<unsafe extern "C" fn()>, ms: u16) {
    controller(|c| {
        c.timer = next;
        c.interval = ms;
    })
}
pub(crate) unsafe fn ck_usb_dcd_start() {
    controller(|c| assert_ne!(c.masked, 0));
}
pub(crate) unsafe fn ck_usb_dcd_enable_irq() {
    controller(|c| assert_ne!(c.masked, 0));
}
pub(crate) unsafe fn ck_usb_dcd_stop() {
    controller(|c| assert_ne!(c.masked, 0));
}
pub(crate) unsafe fn ck_usb_dcd_open(ep: u8) {
    controller(|c| {
        assert_ne!(c.masked, 0);
        if ep & ENDPOINT_NUMBER_MASK != 0 {
            c.data_opens += 1;
        } else {
            c.ep0_changes += 1;
        }
        c.opened[direction(ep)] = true;
        c.halted[direction(ep)] = false;
    })
}
pub(crate) unsafe fn ck_usb_dcd_close(ep: u8) {
    controller(|c| {
        assert_ne!(c.masked, 0);
        if ep & ENDPOINT_NUMBER_MASK == 0 {
            c.ep0_changes += 1;
        }
        c.opened[direction(ep)] = false;
        if ep & 0x80 != 0 {
            c.pending[endpoint(ep)] = false;
        }
    })
}
pub(crate) unsafe fn ck_usb_dcd_stall(ep: u8, halt: u8) {
    controller(|c| {
        assert_ne!(c.masked, 0);
        c.halted[direction(ep)] = halt != 0;
        c.stall_writes[direction(ep)] += 1;
    })
}
pub(crate) unsafe fn ck_usb_dcd_address(address: u8) {
    controller(|c| {
        assert_ne!(c.masked, 0);
        c.ep0_changes += 1;
        c.address = address;
    });
}
pub(crate) unsafe fn ck_usb_dcd_ready(ready: u8) {
    controller(|c| {
        assert_ne!(c.masked, 0);
        c.ready = ready != 0;
    });
}
pub(crate) unsafe fn ck_usb_dcd_receive(ep: u8) {
    controller(|c| {
        assert_ne!(c.masked, 0);
        assert!(c.opened[direction(ep)]);
        c.receives[endpoint(ep)] += 1;
    })
}
pub(crate) unsafe fn ck_usb_dcd_write(ep: u8, bytes: *const u8, length: u16) -> u8 {
    controller(|c| {
        let n = usize::from(length);
        let ix = endpoint(ep);
        assert_ne!(c.masked, 0);
        assert!(c.opened[direction(ep)] && ep & 0x80 != 0 && !c.pending[ix]);
        assert!(
            n <= if ix == 0 {
                EP0_PACKET_BYTES
            } else {
                DATA_PACKET_BYTES
            }
        );
        if c.fail {
            c.fail = false;
            return 0;
        }
        if n != 0 {
            // SAFETY: The fixture caller supplies a live buffer for the ABI byte count.
            c.packets[ix][..n].copy_from_slice(unsafe { core::slice::from_raw_parts(bytes, n) });
        }
        c.lengths[ix] = n;
        c.pending[ix] = true;
        c.submissions[ix] += 1;
        1
    })
}
fn complete(ep: u8) {
    controller(|c| {
        assert!(c.pending[endpoint(ep)]);
        c.pending[endpoint(ep)] = false;
    });
    // SAFETY: The transport fixture serializes this call and owns the fake controller state.
    unsafe { ck_usb_in(ep) };
}
fn setup(kind: u8, request: u8, value: u16, index: u16, length: u16) {
    let mut bytes = [kind, request, 0, 0, 0, 0, 0, 0];
    bytes[2..4].copy_from_slice(&value.to_le_bytes());
    bytes[4..6].copy_from_slice(&index.to_le_bytes());
    bytes[6..8].copy_from_slice(&length.to_le_bytes());
    // SAFETY: The transport fixture serializes this call and owns the fake controller state.
    unsafe { ck_usb_setup(bytes.as_ptr(), u16::try_from(bytes.len()).unwrap()) };
}
fn status() {
    controller(|c| {
        assert!(c.pending[0]);
        assert_eq!(c.lengths[0], 0);
    });
    complete(CONTROL_IN_EP);
}
fn read_control(output: &mut [u8]) -> usize {
    let mut n = 0;
    while controller(|c| c.pending[0]) {
        controller(|c| {
            let end = n + c.lengths[0];
            output[n..end].copy_from_slice(&c.packets[0][..c.lengths[0]]);
            n = end;
        });
        complete(CONTROL_IN_EP);
    }
    // SAFETY: The transport fixture serializes this call and owns the fake controller state.
    assert_eq!(unsafe { ck_usb_out(0, core::ptr::null(), 0) }, 1);
    n
}
// The buffered host API is the reference for bytes, truncation and full packets.
fn compare_control_replies() {
    let mut device = Device::new();
    device.address = ADDRESS;
    device.configured = true;
    let mut check = |kind, request, value, index| {
        let mut expected = [0xa5; CONTROL_BUFFER_BYTES];
        let packet = Setup {
            kind,
            request,
            value,
            index,
            length: 255,
        };
        let Reply::Data(n) = device.setup(&CONFIGURATION, packet, false, &mut expected) else {
            panic!("expected buffered data for {value:#x}");
        };
        let full = u16::try_from(n).unwrap();
        for length in [0, 1, 15, 16, 17, full - 1, full, 255] {
            if length == 0 && request == HID_GET_REPORT {
                continue;
            }
            setup(kind, request, value, index, length);
            if length == 0 {
                status();
                continue;
            }
            let mut actual = [0; CONTROL_BUFFER_BYTES];
            let received = read_control(&mut actual);
            assert_eq!(&actual[..received], &expected[..n.min(usize::from(length))]);
        }
    };
    check(DEVICE_IN, GET_DESCRIPTOR, DEVICE_DESCRIPTOR, 0);
    check(DEVICE_IN, GET_DESCRIPTOR, CONFIGURATION_DESCRIPTOR, 0);
    check(
        DEVICE_IN,
        GET_DESCRIPTOR,
        0x0300 | u16::from(STRING_PRODUCT),
        LANGUAGE_EN_US,
    );
    #[cfg(feature = "usb-hid")]
    {
        let index = u16::from(INTERFACES.ctap());
        check(INTERFACE_IN, GET_DESCRIPTOR, 0x2100, index);
        check(INTERFACE_IN, GET_DESCRIPTOR, REPORT_DESCRIPTOR, index);
        check(CLASS_INTERFACE_IN, HID_GET_REPORT, 0x0100, index);
    }
    #[cfg(feature = "usb-keyboard")]
    {
        let index = u16::from(INTERFACES.keyboard());
        check(INTERFACE_IN, GET_DESCRIPTOR, 0x2100, index);
        check(INTERFACE_IN, GET_DESCRIPTOR, REPORT_DESCRIPTOR, index);
    }
}

fn bus_reset() {
    controller(|c| {
        c.pending.fill(false);
        c.opened.fill(false);
        c.halted.fill(false);
        c.opened[0] = true;
        c.opened[1] = true;
        c.address = 0;
    });
    // SAFETY: The transport fixture serializes this call and owns the fake controller state.
    unsafe { ck_usb_bus_reset() };
}
fn configure() {
    // SAFETY: The transport fixture serializes this call and owns the fake controller state.
    unsafe { init() };
    controller(|c| {
        assert_ne!(c.masked, 0);
        assert_eq!(c.address, 0);
        assert!(!c.ready);
    });
    setup(0, SET_ADDRESS, u16::from(ADDRESS), 0, 0);
    controller(|c| assert_eq!(c.address, ADDRESS));
    status();
    controller(|c| assert_eq!(c.address, ADDRESS));
    setup(0, SET_CONFIGURATION, 1, 0, 0);
    controller(|c| assert!(!c.ready));
    // SAFETY: The transport fixture serializes this call and owns the fake controller state.
    assert_ne!(unsafe { ck_usb_configured() }, 0);
    status();
    #[cfg(feature = "usb-webusb")]
    // SAFETY: The transport fixture serializes this call and owns the fake controller state.
    unsafe {
        crate::transport::webusb::service_reset::<crate::callback_provider::CallbackProvider>();
    }
    assert!(service_complete(service_generation()));
    controller(|c| assert!(c.ready));
}
#[cfg(feature = "usb-hid")]
pub(crate) unsafe fn service_progress(_slot_status: impl FnOnce()) -> Option<u8> {
    controller(|c| c.foreign_progress += 1);
    None
}
#[cfg(feature = "usb-hid")]
pub(crate) unsafe fn presence_progress() {
    unreachable!("HID execution is covered by the core USB-session suite");
}

#[cfg(feature = "usb-webusb")]
mod web;
#[cfg(all(feature = "usb-webusb", feature = "usb-hid"))]
pub(crate) use web::ck_hid_busy;
#[cfg(feature = "usb-webusb")]
pub(crate) use web::{can_preempt, ck_ccid_idle, ck_core_reset, web_begin, web_feed, web_finish};

#[test]
fn hardware_reset_leaves_ep0_to_the_controller() {
    let _guard = crate::TRANSPORT_TEST_LOCK.lock().unwrap();
    controller(|c| c.masked = 1);
    configure();
    let receives = controller(|c| c.receives);
    for ep in [0, CONTROL_IN_EP, EP_CCID, 0x84, 0xff] {
        assert!(!crate::transport::usb_io::tx_idle(ep));
    }
    for ep in [0, CONTROL_IN_EP, EP_CCID_IN, 4, 0xff] {
        // SAFETY: The fixture masks the controller and owns all OUT mailboxes.
        unsafe { ck_usb_receive(ep) };
    }
    controller(|c| assert_eq!(c.receives, receives));

    let changes = controller(|c| c.ep0_changes);
    bus_reset();
    controller(|c| {
        assert_eq!(c.ep0_changes, changes);
        assert_eq!(c.receives, receives);
        assert!(!c.ready);
    });
    // SAFETY: The fixture owns the masked controller through software reset.
    unsafe { deinit() };
    controller(|c| {
        assert_eq!(c.ep0_changes, changes + 5); // Close both, address zero, open both.
        assert_eq!(c.address, 0);
        assert!(c.opened[0] && c.opened[1]);
        assert_eq!(c.receives[0], receives[0] + 1);
        c.masked = 0;
    });
}

#[test]
fn usb_controller_control_endpoints_mailboxes_and_reset() {
    let _guard = crate::TRANSPORT_TEST_LOCK.lock().unwrap();

    controller(|c| c.masked = 1);
    configure();
    compare_control_replies();
    let mut bytes = [0; 256];
    let packet = [0xa5; 64]; // Retained interrupt OUT data, including its entire tail.
    setup(0x80, GET_DESCRIPTOR, DEVICE_DESCRIPTOR, 0, 255);
    assert_eq!(read_control(&mut bytes), 18);
    assert_eq!((bytes[7], bytes[8], bytes[9]), (16, 0xa0, 0x20));
    let bcd = option_env!("CANOKEY_USB_BCD_DEVICE").unwrap_or("0x0100");
    let bcd = match bcd.strip_prefix("0x") {
        Some(hex) => u16::from_str_radix(hex, 16).unwrap(),
        None => bcd.parse().unwrap(),
    };
    assert_eq!(u16::from_le_bytes([bytes[12], bytes[13]]), bcd);
    setup(0x80, GET_DESCRIPTOR, CONFIGURATION_DESCRIPTOR, 0, 255);
    assert_eq!(
        read_control(&mut bytes),
        86 + 32 * (usize::from(INTERFACES.hid) + usize::from(INTERFACES.keyboard))
            + 9 * usize::from(INTERFACES.webusb)
    );
    assert_eq!(
        bytes[4],
        1 + u8::from(INTERFACES.hid) + u8::from(INTERFACES.keyboard) + u8::from(INTERFACES.webusb)
    );
    setup(0x80, GET_DESCRIPTOR, CONFIGURATION_DESCRIPTOR, 0, 9);
    assert_eq!(read_control(&mut bytes), 9);
    let languages = u16::from_be_bytes([DESCRIPTOR_STRING, 0]);
    for lang in [0, LANGUAGE_EN_US] {
        setup(DEVICE_IN, GET_DESCRIPTOR, languages, lang, 255);
        let len = read_control(&mut bytes);
        assert_eq!(&bytes[..len], &[4, DESCRIPTOR_STRING, 0x09, 0x04]);
    }
    let product = option_env!("CANOKEY_USB_PRODUCT").unwrap_or("CanoKey Dev");
    for (index, text) in [
        (STRING_MANUFACTURER, "ACentauri"),
        (STRING_PRODUCT, product),
    ] {
        let value = u16::from_be_bytes([DESCRIPTOR_STRING, index]);
        setup(DEVICE_IN, GET_DESCRIPTOR, value, LANGUAGE_EN_US, 255);
        let len = read_control(&mut bytes);
        let expected = text.encode_utf16().take((CONTROL_BUFFER_BYTES - 2) / 2);
        assert_eq!(len, 2 + 2 * expected.clone().count());
        assert_eq!(usize::from(bytes[0]), len);
        assert_eq!(bytes[1], DESCRIPTOR_STRING);
        assert!(
            bytes[2..len]
                .as_chunks::<2>()
                .0
                .iter()
                .copied()
                .map(u16::from_le_bytes)
                .eq(expected)
        );
    }
    setup(0x80, GET_DESCRIPTOR, CONFIGURATION_DESCRIPTOR, 0, 255);
    controller(|c| assert_eq!(c.lengths[0], 16));
    setup(0x80, GET_CONFIGURATION, 0, 0, 1);
    assert_eq!(read_control(&mut bytes), 1);
    assert_eq!(bytes[0], 1);
    setup(0x80, GET_DESCRIPTOR, CONFIGURATION_DESCRIPTOR, 0, 255);
    let sent = controller(|c| c.submissions[0]);
    // SAFETY: The fixture holds the USB mask and the status OUT contains no bytes.
    unsafe {
        ck_usb_out(0, core::ptr::null(), 0);
        controller(|c| assert!(!c.pending[0]));
        ck_usb_in(CONTROL_IN_EP);
    }
    controller(|c| assert_eq!(c.submissions[0], sent));
    // A truncated or oversized SETUP must also cancel a pending IN.
    for length in [0, 7, 9] {
        setup(0x80, GET_DESCRIPTOR, CONFIGURATION_DESCRIPTOR, 0, 255);
        controller(|c| assert!(c.pending[0]));
        let malformed = [0; 9];
        // SAFETY: The masked fixture owns the complete malformed packet.
        unsafe { ck_usb_setup(malformed.as_ptr(), length) };
        controller(|c| assert!(!c.pending[0] && c.halted[0] && c.halted[1]));
    }
    // Invalid endpoint index high byte must stall both EP0 directions.
    setup(0x82, GET_STATUS, 0, 0x0183, 2);
    controller(|c| assert!(c.halted[0] && c.halted[1]));
    setup(0x80, GET_CONFIGURATION, 0, 0, 1);
    controller(|c| assert!(!c.halted[0] && !c.halted[1]));
    assert_eq!(read_control(&mut bytes), 1);
    setup(2, SET_FEATURE, 0, u16::from(EP_CCID_IN), 0);
    status();
    controller(|c| assert!(c.halted[direction(EP_CCID_IN)]));
    // SAFETY: The controller is masked and the halted endpoint cannot retain packet.
    unsafe {
        let generation = ck_ccid_io_generation();
        #[cfg(feature = "usb-hid")]
        let hid_epoch = crate::transport::hid::io::ck_hid_io_epoch();
        setup(DEVICE_OUT, SET_CONFIGURATION, 1, 0, 0);
        status();
        assert_eq!(ck_ccid_io_generation(), generation);
        #[cfg(feature = "usb-hid")]
        assert_eq!(crate::transport::hid::io::ck_hid_io_epoch(), hid_epoch);
        controller(|c| assert!(!c.halted[direction(EP_CCID_IN)]));
        setup(0x82, GET_STATUS, 0, u16::from(EP_CCID_IN), 2);
        assert_eq!(read_control(&mut bytes), 2);
        assert_eq!(bytes[0], 0);
        assert_eq!(ck_usb_submit(EP_CCID_IN, packet.as_ptr(), 64, 0), 1);
        complete(EP_CCID_IN);
    }
    setup(2, CLEAR_FEATURE, 0, u16::from(EP_CCID_IN), 0);
    status();
    controller(|c| assert!(!c.halted[direction(EP_CCID_IN)]));
    // CLEAR_FEATURE must reach the controller even when already clear:
    // the CIU's clear-stall command also resets the endpoint DATA toggle.
    let writes = controller(|c| c.stall_writes[direction(EP_CCID_IN)]);
    setup(ENDPOINT_OUT, CLEAR_FEATURE, 0, u16::from(EP_CCID_IN), 0);
    status();
    controller(|c| assert_eq!(c.stall_writes[direction(EP_CCID_IN)], writes + 1));
    setup(ENDPOINT_OUT, SET_FEATURE, 0, u16::from(EP_CCID), 0);
    status();
    controller(|c| assert!(c.halted[direction(EP_CCID)]));
    setup(ENDPOINT_IN, GET_STATUS, 0, u16::from(EP_CCID_IN), 2);
    assert_eq!(read_control(&mut bytes), 2);
    assert_eq!(&bytes[..2], &[0, 0]);
    setup(ENDPOINT_IN, GET_STATUS, 0, u16::from(EP_CCID), 2);
    assert_eq!(read_control(&mut bytes), 2);
    assert_eq!(&bytes[..2], &[1, 0]);
    setup(ENDPOINT_OUT, CLEAR_FEATURE, 0, u16::from(EP_CCID), 0);
    status();
    // Keep the transfer storage alive through the last simulated completion.
    let payload: [u8; 128] = core::array::from_fn(|i| u8::try_from(i).unwrap());
    let mut rx = [0; DATA_PACKET_BYTES];
    let mut tick = 0;
    let generation;
    // SAFETY: The fixture owns both mailboxes and keeps packet and payload alive through IN completion.
    unsafe {
        ck_usb_suspend();
        assert_ne!(ck_usb_configured(), 0);
        assert_eq!(ck_usb_submit(EP_CCID_IN, packet.as_ptr(), 64, 0), 0);
        ck_usb_resume();
        assert_ne!(ck_usb_configured(), 0);

        // EP0 and addresses outside EP1..EP3 have no data cursor.
        for ep in [0, DIRECTION_IN, 0x04, 0x84, 0xff] {
            assert_eq!(ck_usb_tx_idle(ep), 0);
            assert_eq!(ck_usb_submit(ep, packet.as_ptr(), 64, 0), -1);
        }
        assert_eq!(ck_usb_submit(EP_CCID_IN, payload.as_ptr(), 128, 1), 1);
        assert_eq!(ck_usb_tx_idle(EP_CCID_IN), 0);
        controller(|c| assert_eq!(c.lengths[3], 64));
        controller(|c| assert_eq!(&c.packets[3], &payload[..64]));
        let submitted_generation = ck_ccid_io_generation();
        let submitted = controller(|c| c.submissions[3]);
        setup(DEVICE_OUT, SET_CONFIGURATION, 1, 0, 0);
        status();
        assert_eq!(ck_ccid_io_generation(), submitted_generation);
        controller(|c| assert!(c.pending[3]));
        controller(|c| assert_eq!(c.submissions[3], submitted));
        controller(|c| assert_eq!(&c.packets[3], &payload[..64]));
        assert_eq!(ck_usb_submit(EP_CCID_IN, payload.as_ptr(), 1, 0), 0);
        complete(EP_CCID_IN);
        controller(|c| assert_eq!(c.lengths[3], 64));
        controller(|c| assert_eq!(&c.packets[3], &payload[64..]));
        complete(EP_CCID_IN);
        controller(|c| assert_eq!(c.lengths[3], 0));
        assert_eq!(ck_usb_tx_idle(EP_CCID_IN), 0);
        complete(EP_CCID_IN);
        assert_ne!(ck_usb_tx_idle(EP_CCID_IN), 0);
        controller(|c| c.fail = true);
        assert_eq!(ck_usb_submit(EP_CCID_IN, packet.as_ptr(), 64, 0), -1);
        assert_ne!(ck_usb_tx_idle(EP_CCID_IN), 0);
        generation = ck_ccid_io_generation();
        assert_eq!(ck_usb_out(EP_CCID, packet.as_ptr(), 64), 0);
        assert_ne!(ck_ccid_io_pending(), 0);
        assert_eq!(
            ck_ccid_io_take(generation, &mut rx, &mut tick),
            Some(DATA_PACKET_BYTES)
        );
        assert_eq!(rx, packet);
        assert_eq!(ck_ccid_io_take(generation, &mut rx, &mut tick), Some(0));
        assert_eq!(ck_ccid_io_pending(), 0);
        controller(|c| assert_ne!(c.masked, 0));
        ck_ccid_io_arm(
            generation,
            packet.first_chunk().unwrap(),
            EXTENSION_INTERVAL,
        );
        controller(|c| assert_eq!(c.interval, EXTENSION_INTERVAL));
        controller(|c| assert!(c.timer.is_some()));
        setup(DEVICE_OUT, SET_CONFIGURATION, 1, 0, 0);
        status();
        assert_eq!(ck_ccid_io_generation(), generation);
        controller(|c| assert!(c.timer.is_some()));
        controller(|c| assert_eq!(c.interval, EXTENSION_INTERVAL));
        #[cfg(feature = "usb-hid")]
        let before = controller(|c| c.foreign_progress);
        assert_eq!(ck_transport_progress(), 1);
        #[cfg(feature = "usb-hid")]
        controller(|c| assert_eq!(c.foreign_progress, before + 1));
        controller(|c| c.now += u32::from(EXTENSION_INTERVAL));
        let callback = controller(|c| c.timer.unwrap());
        callback();
        controller(|c| assert!(c.pending[3]));
        controller(|c| assert_eq!(c.lengths[3], 10));
        complete(EP_CCID_IN);
    }
    #[cfg(feature = "usb-hid")]
    {
        use crate::transport::hid::io::*;
        use crate::transport::with_usb_mask;
        setup(0x81, GET_DESCRIPTOR, REPORT_DESCRIPTOR, 0, 255);
        assert_eq!(read_control(&mut bytes), 34);
        assert_eq!(bytes[0], 6);
        // SAFETY: The masked HID IRQ copies at most one live report into the mailbox.
        unsafe {
            let epoch = ck_hid_io_epoch();
            ck_hid_io_ack_reset(epoch);
            assert_eq!(ck_usb_out(EP_HID, core::ptr::null(), 64), 1);
            assert_eq!(ck_usb_out(EP_HID, packet.as_ptr(), 63), 1);
            assert!(!with_usb_mask(|mask| copy_input(mask, &mut rx, epoch)));
            assert_eq!(ck_usb_out(EP_HID, packet.as_ptr(), 64), 0);
            rx.fill(0);
            assert!(!with_usb_mask(|mask| copy_input(mask, &mut bytes, epoch)));
            assert!(with_usb_mask(|mask| copy_input(mask, &mut rx, epoch)));
            assert_eq!(rx, packet);
            with_usb_mask(|mask| consume_input(mask, epoch.wrapping_sub(1)));
            assert_eq!(rx_can_accept(), 0);
            with_usb_mask(|mask| consume_input(mask, epoch));
            assert_eq!(rx_can_accept(), 1);
            ck_usb_receive(EP_HID);
        }
    }
    #[cfg(feature = "usb-keyboard")]
    {
        let interface = 1 + u16::from(INTERFACES.hid) + u16::from(INTERFACES.webusb);
        setup(0x81, GET_DESCRIPTOR, REPORT_DESCRIPTOR, interface, 255);
        assert_eq!(read_control(&mut bytes), 80);
        assert_eq!(bytes[0], 5);
        // HID SET_IDLE/GET_IDLE and unnumbered one-byte LED output.
        setup(0x21, 10, 0x0700, interface, 0);
        status();
        setup(0xa1, 2, 0, interface, 1);
        assert_eq!(read_control(&mut bytes), 1);
        assert_eq!(bytes[0], 7);
        setup(0x21, 9, 0x0200, interface, 1);
        controller(|c| assert!(!c.pending[0]));
        let led = [0xe7];
        // SAFETY: The masked IRQ reads each LED packet synchronously before its storage expires.
        unsafe {
            assert_eq!(ck_usb_out(0, led.as_ptr(), 1), 1);
            status();
            assert_eq!({ USB.device.policy.leds }, 7);
            let old_led = [1, 7];
            ck_usb_out(EP_KEYBOARD, [0xe2].as_ptr(), 1);
            ck_usb_out(EP_KEYBOARD, old_led.as_ptr(), 2);
            assert_eq!({ USB.device.policy.leds }, 2);
            setup(0x21, 9, 0x0200, interface, 1);
            assert_eq!(ck_usb_out(0, old_led.as_ptr(), 2), 1);
        }
        controller(|c| assert!(c.halted[1]));
    }
    #[cfg(feature = "usb-hid")]
    {
        use crate::transport::hid::io::ck_hid_io_epoch;
        // SAFETY: The masked IRQ retains payload until the simulated HID completion.
        unsafe {
            let epoch = ck_hid_io_epoch();
            setup(1, SET_INTERFACE, 0, 0, 0);
            status();
            assert_ne!(ck_hid_io_epoch(), epoch);
            assert_eq!(ck_ccid_io_generation(), generation);
            controller(|c| assert!(c.timer.is_some() && c.ready));

            // A HID IN completion can interrupt before the main loop services
            // a CCID-only reset. The unrelated lease must still be retired.
            assert_eq!(ck_usb_submit(EP_HID_IN, payload.as_ptr(), 64, 0), 1);
            setup(
                INTERFACE_OUT,
                SET_INTERFACE,
                0,
                u16::from(INTERFACES.ccid()),
                0,
            );
            status();
            complete(EP_HID_IN);
            assert_ne!(ck_usb_tx_idle(EP_HID_IN), 0);
            assert!(!global_reset_pending());
        }
    }
    #[cfg(feature = "usb-webusb")]
    web::scenario();

    // SETUP always reopens EP0 before dispatching the request.
    let opens = controller(|c| c.data_opens);
    let stalled = controller(|c| c.stall_writes[1]);
    setup(
        INTERFACE_OUT,
        SET_INTERFACE,
        0,
        u16::from(INTERFACES.count()),
        0,
    );
    controller(|c| {
        assert!(c.halted[1]);
        assert!(c.stall_writes[1] > stalled);
        assert_eq!(c.data_opens, opens);
    });

    // Only an accepted control status can publish the CCID ABORT.
    let ccid = u16::from(INTERFACES.ccid());
    let epoch = ck_ccid_io_generation();
    controller(|c| c.fail = true);
    setup(CLASS_INTERFACE_OUT, CCID_ABORT, 0x4200, ccid, 0);
    controller(|c| assert!(c.halted[0] && c.halted[1]));
    assert!(!cancelled(epoch));
    setup(CLASS_INTERFACE_OUT, CCID_ABORT, 0x4200, ccid, 0);
    status();
    assert!(cancelled(epoch));
    setup(INTERFACE_OUT, SET_INTERFACE, 0, ccid, 0);
    status();
    assert!(!cancelled(ck_ccid_io_generation()));

    // SAFETY: Both resets revoke the outstanding IN lease before payload goes out of scope.
    unsafe {
        let generation = ck_ccid_io_generation();
        assert_eq!(ck_usb_submit(EP_CCID_IN, payload.as_ptr(), 128, 1), 1);
        ck_ccid_io_arm(
            generation,
            packet.first_chunk().unwrap(),
            EXTENSION_INTERVAL,
        );
        bus_reset();
        controller(|c| assert!(!c.ready && c.timer.is_none()));
        assert_eq!(ck_usb_configured(), 0);
        assert_ne!(ck_ccid_io_generation(), generation);
        assert_eq!(ck_ccid_io_take(generation, &mut rx, &mut tick), None);
        let sent = controller(|c| c.submissions[3]);
        ck_usb_in(EP_CCID_IN);
        controller(|c| assert_eq!(c.submissions[3], sent));
        setup(0, SET_ADDRESS, u16::from(ADDRESS), 0, 0);
        status();
        setup(0, SET_CONFIGURATION, 1, 0, 0);
        status();
        assert!(service_complete(service_generation()));
        let generation = ck_ccid_io_generation();
        assert_eq!(ck_usb_submit(EP_CCID_IN, payload.as_ptr(), 128, 1), 1);
        setup(0, SET_CONFIGURATION, 0, 0, 0);
        status();
        controller(|c| assert!(!c.ready && c.timer.is_none() && !c.pending[3]));
        assert_eq!(ck_usb_configured(), 0);
        assert_ne!(ck_ccid_io_generation(), generation);
        assert_eq!(ck_ccid_io_take(generation, &mut rx, &mut tick), None);
        let sent = controller(|c| c.submissions[3]);
        ck_usb_in(EP_CCID_IN);
        controller(|c| assert_eq!(c.submissions[3], sent));
    }
    setup(0, SET_ADDRESS, 27, 0, 0);
    controller(|c| assert_eq!(c.address, 27));
    setup(0x80, GET_STATUS, 0, 0, 2);
    assert_eq!(read_control(&mut bytes), 2);
    controller(|c| assert_eq!(c.address, 27));
    setup(0, SET_CONFIGURATION, 1, 0, 0);
    status();
    assert!(service_complete(service_generation()));
    controller(|c| assert!(c.ready));
    // SAFETY: The fixture owns the controller through reset and shutdown.
    unsafe {
        enter(Bus::reset);
        controller(|c| assert_eq!(c.address, 0));
        controller(|c| assert!(!c.ready && !c.pending[0] && !c.pending[3]));
        controller(|c| assert!(!c.opened[2] && !c.opened[4] && !c.opened[6]));
        controller(|c| c.masked = 0);
        deinit();
    }
    controller(|c| assert_eq!(c.masked, 0));
}

#[test]
fn lifecycle_cleanup_gates_class_input_and_rejects_stale_completion() {
    let _guard = crate::TRANSPORT_TEST_LOCK.lock().unwrap();

    controller(|c| c.masked = 1);
    configure();
    bus_reset();
    setup(DEVICE_OUT, SET_ADDRESS, u16::from(ADDRESS), 0, 0);
    status();
    let receives = controller(|c| c.receives);
    setup(DEVICE_OUT, SET_CONFIGURATION, 1, 0, 0);
    status();
    let interrupted = service_generation();
    let packet = [0xa5; DATA_PACKET_BYTES];
    controller(|c| {
        assert!(!c.ready);
        assert_eq!(c.receives[1..], receives[1..]);
    });
    // SAFETY: The masked controller holds these live reports while cleanup is pending.
    unsafe {
        assert_eq!(ck_usb_out(EP_CCID, packet.as_ptr(), 64), 0);
        assert_ne!(ck_ccid_io_pending(), 0);
        let mut tick = 0;
        assert_eq!(
            ck_ccid_io_take(
                ck_ccid_io_generation(),
                &mut [0; DATA_PACKET_BYTES],
                &mut tick
            ),
            None
        );
        #[cfg(feature = "usb-hid")]
        {
            use crate::transport::hid::io::*;
            use crate::transport::with_usb_mask;
            let mut output = [0; DATA_PACKET_BYTES];
            let epoch = ck_hid_io_epoch();
            ck_hid_io_ack_reset(epoch);
            assert_eq!(ck_usb_out(EP_HID, packet.as_ptr(), 64), 0);
            assert!(!with_usb_mask(|mask| copy_input(mask, &mut output, epoch)));
        }
        assert_eq!(ck_usb_submit(EP_CCID_IN, packet.as_ptr(), 64, 0), 0);
        ck_usb_receive(EP_CCID);
    }
    controller(|c| assert_eq!(c.receives[1..], receives[1..]));
    // Model a reset/configuration IRQ between cleanup and acknowledgement.
    setup(DEVICE_OUT, SET_CONFIGURATION, 0, 0, 0);
    status();
    setup(DEVICE_OUT, SET_CONFIGURATION, 1, 0, 0);
    status();
    assert_eq!(ck_ccid_io_pending(), 0);
    #[cfg(feature = "usb-hid")]
    assert_ne!(crate::transport::hid::io::rx_can_accept(), 0);
    assert!(!service_complete(interrupted));
    controller(|c| {
        assert!(!c.ready);
        assert_eq!(c.receives[1..], receives[1..]);
    });
    let current = service_generation();
    assert!(service_complete(current));
    controller(|c| assert!(c.ready));
    for ep in EP_KEYBOARD..=EP_CCID {
        assert_eq!(
            controller(|c| c.receives[ep as usize]),
            receives[ep as usize] + usize::from(INTERFACES.endpoint(ep as u16))
        );
    }
    let armed = controller(|c| c.receives);
    assert!(service_complete(current));
    controller(|c| assert_eq!(c.receives, armed));
    // SAFETY: The packet remains live until the controller is stopped.
    unsafe {
        assert_eq!(ck_usb_out(EP_CCID, packet.as_ptr(), 64), 0);
        assert_ne!(ck_ccid_io_pending(), 0);
        deinit();
    }
    controller(|c| c.masked = 0);
}

#[cfg(feature = "usb-keyboard")]
#[test]
fn keyboard_release_and_idle_run_without_an_application_turn() {
    let _guard = crate::TRANSPORT_TEST_LOCK.lock().unwrap();
    controller(|c| c.masked = 1);
    configure();
    let interface = u16::from(INTERFACES.keyboard());
    let press = [0x02, 0, 0x04, 0, 0, 0, 0, 0];
    let mut bytes = [0; KEYBOARD_PACKET_BYTES];
    let epoch = keyboard_epoch();
    controller(|c| c.fail = true);
    assert!(!send_key(&press, epoch));
    setup(CLASS_INTERFACE_IN, HID_GET_REPORT, 0x0100, interface, 8);
    assert_eq!(read_control(&mut bytes), 8);
    assert_eq!(bytes, NEUTRAL);
    let mut report = press;
    assert!(send_key(&report, epoch));
    report.fill(0x5a);
    assert!(!send_key(&report, epoch));
    setup(CLASS_INTERFACE_IN, HID_GET_REPORT, 0x0100, interface, 8);
    assert_eq!(read_control(&mut bytes), 8);
    assert_eq!(bytes, press);
    // SAFETY: The fixture holds the IRQ mask after the control transfer.
    let copy = unsafe { enter(|bus| bus.state().control) };
    assert_eq!(&copy[..KEYBOARD_PACKET_BYTES], &NEUTRAL);
    controller(|c| c.fail = true);
    setup(CLASS_INTERFACE_IN, HID_GET_REPORT, 0x0100, interface, 8);
    controller(|c| assert!(c.halted[0] && c.halted[1]));
    // SAFETY: The rejected FIFO write returned without retaining a pointer.
    let copy = unsafe { enter(|bus| bus.state().control) };
    assert_eq!(&copy[..KEYBOARD_PACKET_BYTES], &NEUTRAL);
    complete(EP_KEYBOARD_IN);
    controller(|c| {
        assert!(c.pending[1]);
        assert_eq!(&c.packets[1][..8], &[0; 8]);
    });
    setup(CLASS_INTERFACE_IN, HID_GET_REPORT, 0x0100, interface, 8);
    assert_eq!(read_control(&mut bytes), 8);
    assert_eq!(bytes, [0; 8]);
    complete(EP_KEYBOARD_IN);
    assert!(send_key(&press, epoch));
    setup(INTERFACE_OUT, SET_INTERFACE, 0, interface, 0);
    status();
    assert!(!send_key(&press, epoch));
    setup(CLASS_INTERFACE_IN, HID_GET_REPORT, 0x0100, interface, 8);
    assert_eq!(read_control(&mut bytes), 8);
    assert_eq!(bytes, NEUTRAL);
    controller(|c| c.now = u32::MAX - 20);
    setup(CLASS_INTERFACE_OUT, HID_SET_IDLE, 0x0a00, interface, 0);
    status();
    controller(|c| c.now = 18);
    keyboard_idle();
    controller(|c| assert!(!c.pending[1]));
    controller(|c| c.now = 19);
    keyboard_idle();
    controller(|c| assert!(c.pending[1]));
    complete(EP_KEYBOARD_IN);
    setup(CLASS_INTERFACE_OUT, HID_SET_IDLE, 0, interface, 0);
    status();
    controller(|c| c.now += 100);
    keyboard_idle();
    controller(|c| assert!(!c.pending[1]));
    // SAFETY: The fixture owns the masked controller.
    unsafe { deinit() };
    controller(|c| c.masked = 0);
}
