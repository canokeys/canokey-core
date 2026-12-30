// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::transport::webusb::{block_competitor, try_preempt};
use canokey_core::runtime::webusb::{
    RESPONSE_LIMIT, STATUS_HOLD, STATUS_IDLE, STATUS_PROCESSING, STATUS_RESPONSE,
};

struct Policy {
    ccid_idle: bool,
    hid_busy: bool,
    reset_during_exchange: bool,
    exchange_error: bool,
    resets: usize,
    exchanges: usize,
    preemptable: bool,
    input: std::vec::Vec<u8>,
}
static mut POLICY: Policy = Policy {
    ccid_idle: true,
    hid_busy: false,
    reset_during_exchange: false,
    exchange_error: false,
    resets: 0,
    exchanges: 0,
    preemptable: false,
    input: std::vec::Vec::new(),
};
fn policy() -> &'static mut Policy {
    // SAFETY: The transport fixture serializes this call and owns the fake controller state.
    unsafe { &mut *core::ptr::addr_of_mut!(POLICY) }
}
pub(crate) unsafe fn ck_ccid_idle() -> u8 {
    u8::from(policy().ccid_idle)
}
#[cfg(feature = "usb-hid")]
pub(crate) unsafe fn ck_hid_busy() -> u8 {
    u8::from(policy().hid_busy)
}
pub(crate) unsafe fn can_preempt() -> bool {
    policy().preemptable
}
pub(crate) unsafe fn ck_core_reset() {
    policy().resets += 1;
}
pub(crate) fn web_begin(_length: usize) {
    policy().input.clear();
}
pub(crate) fn web_feed(bytes: &[u8]) {
    policy().input.extend_from_slice(bytes);
}
pub(crate) unsafe fn web_finish(owner: u8, out: *mut u8, capacity: usize) -> i32 {
    let input = policy().input.clone();
    let length = input.len();
    assert_eq!(owner, canokey_core::runtime::owners::OWNER_WEBUSB);
    assert_eq!(capacity, RESPONSE_LIMIT);
    assert!(matches!(length, 5 | 261 | 288));
    let input = input.as_slice();
    if length == SELECT.len() {
        assert_eq!(input, &SELECT);
    } else {
        // The 261-byte transport case is a valid short Case4S APDU, not
        // arbitrary bytes that bypass production envelope validation.
        let header = [0x80, 0x10, 0, 0, 255];
        for (i, byte) in input.iter().enumerate() {
            // Fixture payloads repeat the byte pattern every 256 bytes.
            #[allow(clippy::cast_possible_truncation)]
            let pattern = i as u8;
            assert_eq!(
                *byte,
                if length == 261 && i < header.len() {
                    header[i]
                } else {
                    pattern
                }
            );
        }
    }
    policy().exchanges += 1;
    // EP0 status/progress while execution owns shared storage must leave it intact.
    let mut bytes = [0; 256];
    setup(VENDOR_INTERFACE_IN, 2, 0, u16::from(INTERFACES.hid), 1);
    assert_eq!(read_control(&mut bytes), 1);
    assert_eq!(bytes[0], STATUS_PROCESSING);
    #[cfg(feature = "usb-hid")]
    let before = controller().foreign_progress;
    // SAFETY: The transport fixture serializes this call and owns the fake controller state.
    assert_eq!(unsafe { ck_transport_progress() }, 1);
    #[cfg(feature = "usb-hid")]
    assert_eq!(controller().foreign_progress, before + 1);
    if policy().reset_during_exchange {
        // SAFETY: The transport fixture serializes this call and owns the fake controller state.
        unsafe { ck_usb_reset() };
        // SAFETY: The transport fixture serializes this call and owns the fake controller state.
        assert_eq!(unsafe { ck_transport_progress() }, 0);
    }
    if policy().exchange_error {
        return -1;
    }
    // SAFETY: The fixture caller supplies a live buffer for the ABI byte count.
    let out = unsafe { core::slice::from_raw_parts_mut(out, capacity) };
    for (i, byte) in out[..256].iter_mut().enumerate() {
        // This slice contains exactly one cycle of the byte pattern.
        *byte = u8::try_from(i).unwrap();
    }
    out[256..258].copy_from_slice(&[0x90, 0]);
    i32::try_from(RESPONSE_LIMIT).unwrap()
}

pub(super) fn scenario() {
    // SAFETY: The transport fixture serializes this call and owns the fake controller state.
    unsafe {
        let mut bytes = [0; 256];
        let interface = u16::from(INTERFACES.hid);
        for reset in [false, true] {
            if reset {
                bus_reset();
                setup(DEVICE_OUT, SET_ADDRESS, u16::from(ADDRESS), 0, 0);
                status();
            } else {
                setup(DEVICE_OUT, SET_CONFIGURATION, 0, 0, 0);
                status();
            }
            setup(DEVICE_OUT, SET_CONFIGURATION, 1, 0, 0);
            status();
            assert!(!controller().ready);
            let exchanges = policy().exchanges;
            let blocked = block_competitor();
            setup(
                VENDOR_INTERFACE_OUT,
                0,
                0,
                interface,
                u16::try_from(SELECT.len()).unwrap(),
            );
            assert!(controller().halted[0] && controller().halted[1]);
            assert_eq!(block_competitor(), blocked);
            setup(VENDOR_INTERFACE_IN, 2, 0, interface, 1);
            assert_eq!(read_control(&mut bytes), 1);
            assert_eq!(bytes[0], STATUS_IDLE);
            setup(DEVICE_IN, GET_CONFIGURATION, 0, 0, 1);
            assert_eq!(read_control(&mut bytes), 1);
            assert_eq!(bytes[0], 1);
            crate::transport::webusb::poll::<crate::callback_provider::CallbackProvider>();
            assert_eq!(policy().exchanges, exchanges);
            assert!(!block_competitor());
            assert!(service_complete(service_generation()));
            assert!(controller().ready);
        }
        // BOS, WebUSB URL index 1 and Microsoft OS 2.0 descriptor set.
        setup(DEVICE_IN, GET_DESCRIPTOR, 0x0f00, 0, 255);
        assert_eq!(read_control(&mut bytes), 57);
        assert_eq!(bytes[1], 15);
        setup(0xc0, 1, 1, 2, 255);
        assert_eq!(read_control(&mut bytes), 23);
        assert_eq!(&bytes[3..23], b"console.canokeys.org");
        setup(0xc0, 2, 0, 7, 255);
        assert_eq!(read_control(&mut bytes), 178);
        assert_eq!(u16::from(bytes[22]), interface);
        let epoch = ck_ccid_io_generation();
        setup(INTERFACE_OUT, SET_INTERFACE, 0, interface, 0);
        status();
        assert_eq!(ck_ccid_io_generation(), epoch);
        crate::transport::webusb::poll::<crate::callback_provider::CallbackProvider>();
        for hid_busy in [false, true] {
            policy().ccid_idle = hid_busy;
            policy().hid_busy = hid_busy;
            if hid_busy && !INTERFACES.hid {
                continue;
            }
            let before = policy().resets;
            setup(
                VENDOR_INTERFACE_OUT,
                0,
                0,
                interface,
                u16::try_from(SELECT.len()).unwrap(),
            );
            assert_eq!(
                ck_usb_out(0, SELECT.as_ptr(), u16::try_from(SELECT.len()).unwrap()),
                0
            );
            assert!(block_competitor());
            crate::transport::webusb::poll::<crate::callback_provider::CallbackProvider>();
            assert!(!block_competitor());
            assert!(controller().halted[1]);
            crate::transport::webusb::assert_packet_erased();
            assert_eq!(policy().resets, before);
            assert_eq!(policy().exchanges, 0);
        }
        policy().ccid_idle = true;
        policy().hid_busy = false;
        // A superseding SETUP cancels an admitted, partially copied command.
        let fragment = [0xA5; EP0_PACKET_BYTES];
        let shared = crate::transport::ccid::ck_ccid_response_buffer();
        setup(VENDOR_INTERFACE_OUT, 0, 0, interface, 32);
        assert_eq!(
            ck_usb_out(0, fragment.as_ptr(), u16::try_from(fragment.len()).unwrap()),
            0
        );
        crate::transport::webusb::poll::<crate::callback_provider::CallbackProvider>();
        assert_eq!(
            core::slice::from_raw_parts(shared, fragment.len()),
            &fragment
        );
        setup(VENDOR_INTERFACE_IN, 2, 0, interface, 1);
        assert_eq!(read_control(&mut bytes), 1);
        crate::transport::webusb::poll::<crate::callback_provider::CallbackProvider>();
        assert_eq!(
            core::slice::from_raw_parts(shared, fragment.len()),
            &[0; EP0_PACKET_BYTES]
        );
        assert!(!block_competitor());
        // An incomplete OUT transfer stalls EP0 without dispatching an APDU.
        let select_bytes = u16::try_from(SELECT.len()).unwrap();
        let resets = policy().resets;
        setup(VENDOR_INTERFACE_OUT, 0, 0, interface, select_bytes + 1);
        assert_eq!(ck_usb_out(0, SELECT.as_ptr(), select_bytes), 0);
        crate::transport::webusb::poll::<crate::callback_provider::CallbackProvider>();
        assert!(controller().halted[0] && controller().halted[1]);
        assert_eq!(policy().exchanges, 0);
        crate::transport::webusb::poll::<crate::callback_provider::CallbackProvider>();
        assert_eq!(policy().resets, resets);
        assert!(!block_competitor());
        setup(
            VENDOR_INTERFACE_OUT,
            0,
            0,
            interface,
            u16::try_from(SELECT.len()).unwrap(),
        );
        assert_eq!(
            ck_usb_out(0, SELECT.as_ptr(), u16::try_from(SELECT.len()).unwrap()),
            0
        );
        crate::transport::webusb::poll::<crate::callback_provider::CallbackProvider>();
        assert_eq!(policy().exchanges, 1);
        setup(VENDOR_INTERFACE_IN, 2, 0, interface, 1);
        assert_eq!(read_control(&mut bytes), 1);
        assert_eq!(bytes[0], 0);
        setup(VENDOR_INTERFACE_IN, 1, 0, interface, 256);
        assert_eq!(read_control(&mut bytes), 256);
        for (i, byte) in bytes.iter().enumerate() {
            // This reply holds exactly one cycle of the byte pattern.
            assert_eq!(*byte, u8::try_from(i).unwrap());
        }
        setup(VENDOR_INTERFACE_IN, 2, 0, interface, 1);
        assert_eq!(read_control(&mut bytes), 1);
        assert_eq!(bytes[0], STATUS_HOLD);
        let before = policy().resets;
        assert!(!try_preempt::<crate::callback_provider::CallbackProvider>(
            true, false
        ));
        policy().preemptable = true;
        assert!(!try_preempt::<crate::callback_provider::CallbackProvider>(
            false, false
        ));
        assert_eq!(policy().resets, before);
        assert!(try_preempt::<crate::callback_provider::CallbackProvider>(
            true, false
        ));
        assert_eq!(policy().resets, before + 1);
        assert!(!block_competitor());
        controller().now += 2000;
        crate::transport::webusb::poll::<crate::callback_provider::CallbackProvider>();
        assert_eq!(policy().resets, before + 1);
        policy().preemptable = false;
        setup(VENDOR_INTERFACE_IN, 2, 0, interface, 1);
        assert_eq!(read_control(&mut bytes), 1);
        assert_eq!(bytes[0], STATUS_IDLE);
        setup(VENDOR_INTERFACE_OUT, 0, 0, interface, 261);
        // The first fragment is one EP0 packet (16 bytes).
        let mut fragment: [u8; EP0_PACKET_BYTES] =
            core::array::from_fn(|i| u8::try_from(i).unwrap());
        fragment[..5].copy_from_slice(&[0x80, 0x10, 0, 0, 255]);
        assert_eq!(
            ck_usb_out(0, fragment.as_ptr(), u16::try_from(fragment.len()).unwrap()),
            0
        );
        crate::transport::webusb::poll::<crate::callback_provider::CallbackProvider>();
        for offset in (EP0_PACKET_BYTES..261).step_by(EP0_PACKET_BYTES) {
            let count = (261 - offset).min(EP0_PACKET_BYTES);
            for (i, byte) in fragment.iter_mut().enumerate() {
                // Continue the repeating byte pattern across the 256-byte boundary.
                #[allow(clippy::cast_possible_truncation)]
                let pattern = (offset + i) as u8;
                *byte = pattern;
            }
            assert_eq!(
                ck_usb_out(0, fragment.as_ptr(), u16::try_from(count).unwrap()),
                0
            );
            crate::transport::webusb::poll::<crate::callback_provider::CallbackProvider>();
        }
        // The mock execution issues a new SETUP after the final packet.
        crate::transport::webusb::poll::<crate::callback_provider::CallbackProvider>();
        assert_eq!(policy().exchanges, 2);
        setup(VENDOR_INTERFACE_IN, 1, 0, interface, 2);
        assert_eq!(read_control(&mut bytes), 2);
        assert_eq!(&bytes[..2], &[0, 1]);
        controller().now += 2000;
        crate::transport::webusb::poll::<crate::callback_provider::CallbackProvider>();
        let resets = policy().resets;
        assert!(block_competitor());
        assert_eq!(policy().resets, resets);
        setup(VENDOR_INTERFACE_OUT, 0, 0, interface, 0);
        setup(VENDOR_INTERFACE_IN, 2, 0, interface, 1);
        assert_eq!(read_control(&mut bytes), 1);
        assert_eq!(bytes[0], STATUS_IDLE);
        crate::transport::webusb::poll::<crate::callback_provider::CallbackProvider>();
        assert_eq!(policy().exchanges, 2);
        policy().exchange_error = true;
        setup(
            VENDOR_INTERFACE_OUT,
            0,
            0,
            interface,
            u16::try_from(SELECT.len()).unwrap(),
        );
        assert_eq!(
            ck_usb_out(0, SELECT.as_ptr(), u16::try_from(SELECT.len()).unwrap()),
            0
        );
        crate::transport::webusb::poll::<crate::callback_provider::CallbackProvider>();
        assert_eq!(policy().exchanges, 3);
        setup(
            VENDOR_INTERFACE_IN,
            1,
            0,
            interface,
            u16::try_from(RESPONSE_LIMIT).unwrap(),
        );
        assert_eq!(read_control(&mut bytes), 2);
        assert_eq!(&bytes[..2], &[0x6f, 0]);
        controller().now += 2000;
        crate::transport::webusb::poll::<crate::callback_provider::CallbackProvider>();
        policy().exchange_error = false;
        policy().reset_during_exchange = true;
        setup(
            VENDOR_INTERFACE_OUT,
            0,
            0,
            interface,
            u16::try_from(SELECT.len()).unwrap(),
        );
        assert_eq!(
            ck_usb_out(0, SELECT.as_ptr(), u16::try_from(SELECT.len()).unwrap()),
            0
        );
        crate::transport::webusb::poll::<crate::callback_provider::CallbackProvider>();
        assert_eq!(policy().exchanges, 4);
        assert!(!controller().ready);
        crate::transport::webusb::poll::<crate::callback_provider::CallbackProvider>();
        assert!(
            core::slice::from_raw_parts(shared, RESPONSE_LIMIT)
                .iter()
                .all(|&byte| byte == 0)
        );
        policy().reset_during_exchange = false;
        configure();
        crate::transport::webusb::poll::<crate::callback_provider::CallbackProvider>();
        setup(
            VENDOR_INTERFACE_OUT,
            0,
            0,
            interface,
            u16::try_from(SELECT.len()).unwrap(),
        );
        assert_eq!(
            ck_usb_out(0, SELECT.as_ptr(), u16::try_from(SELECT.len()).unwrap()),
            0
        );
        bus_reset();
        assert!(!controller().ready);
        assert_eq!(ck_usb_configured(), 0);
        crate::transport::webusb::poll::<crate::callback_provider::CallbackProvider>();
        assert_eq!(policy().exchanges, 4);
        assert!(!block_competitor());
        setup(DEVICE_OUT, SET_ADDRESS, u16::from(ADDRESS), 0, 0);
        status();
        setup(DEVICE_OUT, SET_CONFIGURATION, 1, 0, 0);
        status();
        crate::transport::webusb::service_reset::<crate::callback_provider::CallbackProvider>();
        assert!(service_complete(service_generation()));
        setup(VENDOR_INTERFACE_IN, 2, 0, interface, 1);
        assert_eq!(read_control(&mut bytes), 1);
        assert_eq!(bytes[0], STATUS_IDLE);
        retained_lifecycle();
        // Whole-envelope rejection must produce a pollable APDU status
        // without beginning a Core frame or cancelling its selected context.
        setup(
            VENDOR_INTERFACE_OUT,
            0,
            0,
            interface,
            u16::try_from(SELECT.len()).unwrap(),
        );
        assert_eq!(
            ck_usb_out(0, SELECT.as_ptr(), u16::try_from(SELECT.len()).unwrap()),
            0
        );
        crate::transport::webusb::poll::<crate::callback_provider::CallbackProvider>();
        setup(VENDOR_INTERFACE_IN, 1, 0, interface, 2);
        assert_eq!(read_control(&mut bytes), 2);
        let exchanges = policy().exchanges;
        let resets = policy().resets;
        let malformed = [0, 0x20, 0, 0, 9, 1, 2, 3, 4, 5, 6, 7, 8];
        setup(
            VENDOR_INTERFACE_OUT,
            0,
            0,
            interface,
            u16::try_from(malformed.len()).unwrap(),
        );
        assert_eq!(
            ck_usb_out(
                0,
                malformed.as_ptr(),
                u16::try_from(malformed.len()).unwrap()
            ),
            0
        );
        crate::transport::webusb::poll::<crate::callback_provider::CallbackProvider>();
        assert_eq!(policy().exchanges, exchanges);
        assert_eq!(policy().resets, resets);
        // A status-only reply must discard all command bytes before IN.
        crate::transport::webusb::assert_packet_erased();
        assert!(
            core::slice::from_raw_parts(shared.add(2), malformed.len() - 2)
                .iter()
                .all(|&b| b == 0)
        );
        setup(VENDOR_INTERFACE_IN, 1, 0, interface, 2);
        assert_eq!(read_control(&mut bytes), 2);
        assert_eq!(&bytes[..2], &[0x67, 0]);
        assert_eq!(core::slice::from_raw_parts(shared, 2), &[0, 0]);
    }
}

fn retained_lifecycle() {
    // SAFETY: The transport fixture serializes this call and owns the fake controller state.
    unsafe {
        let interface = u16::from(INTERFACES.hid);
        let mut bytes = [0; 2];
        for reset in [false, true] {
            for hold in [false, true] {
                setup(
                    VENDOR_INTERFACE_OUT,
                    0,
                    0,
                    interface,
                    u16::try_from(SELECT.len()).unwrap(),
                );
                assert_eq!(
                    ck_usb_out(0, SELECT.as_ptr(), u16::try_from(SELECT.len()).unwrap()),
                    0
                );
                crate::transport::webusb::poll::<crate::callback_provider::CallbackProvider>();
                if hold {
                    setup(VENDOR_INTERFACE_IN, 1, 0, interface, 2);
                    assert_eq!(read_control(&mut bytes), 2);
                }
                let exchanges = policy().exchanges;
                if reset {
                    bus_reset();
                    setup(DEVICE_OUT, SET_ADDRESS, u16::from(ADDRESS), 0, 0);
                    status();
                } else {
                    setup(DEVICE_OUT, SET_CONFIGURATION, 0, 0, 0);
                    status();
                }
                setup(DEVICE_OUT, SET_CONFIGURATION, 1, 0, 0);
                status();
                assert!(!controller().ready);
                for request in [1, 0] {
                    setup(VENDOR_INTERFACE_IN, 2, 0, interface, 1);
                    assert_eq!(read_control(&mut bytes), 1);
                    assert_eq!(bytes[0], if hold { STATUS_HOLD } else { STATUS_RESPONSE });
                    setup(
                        if request == 0 {
                            VENDOR_INTERFACE_OUT
                        } else {
                            VENDOR_INTERFACE_IN
                        },
                        request,
                        0,
                        interface,
                        u16::try_from(SELECT.len()).unwrap(),
                    );
                    assert!(controller().halted[0] && controller().halted[1]);
                }
                crate::transport::webusb::poll::<crate::callback_provider::CallbackProvider>();
                assert_eq!(policy().exchanges, exchanges);
                assert!(service_complete(service_generation()));
                setup(VENDOR_INTERFACE_IN, 2, 0, interface, 1);
                assert_eq!(read_control(&mut bytes), 1);
                assert_eq!(bytes[0], STATUS_IDLE);
                setup(VENDOR_INTERFACE_IN, 1, 0, interface, 2);
                assert!(controller().halted[0] && controller().halted[1]);
            }
        }
    }
}
