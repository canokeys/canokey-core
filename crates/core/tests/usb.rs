// SPDX-License-Identifier: Apache-2.0
use canokey_core::runtime::usb::{
    ControlIn, Device, Reply,
    descriptors::{Configuration, Interfaces},
};
use canokey_protocol::usb::{
    CCID_ABORT, CCID_GET_CLOCK_FREQUENCIES, CCID_GET_DATA_RATES, CLASS_INTERFACE_IN,
    CLASS_INTERFACE_OUT, CLEAR_FEATURE, CONTROL_BUFFER_BYTES, DATA_PACKET_BYTES, DEVICE_OUT,
    ENDPOINT_OUT, EP_CCID, EP_CCID_IN, EP_HID, EP_HID_IN, EP_KEYBOARD, EP_KEYBOARD_IN,
    HID_GET_REPORT, SET_CONFIGURATION, SET_FEATURE, Setup,
};
fn request(kind: u8, request: u8, value: u16, index: u16, length: u16) -> Setup {
    Setup {
        kind,
        request,
        value,
        index,
        length,
    }
}
#[test]
fn setup_literal_little_endian_and_exact_length() {
    assert_eq!(
        Setup::decode(&[0x81, 6, 0, 0x22, 2, 0, 0xff, 1]),
        Some(request(0x81, 6, 0x2200, 2, 511))
    );
    for n in 0..16 {
        if n != 8 {
            assert!(Setup::decode(&[0; 16][..n]).is_none());
        }
    }
}
#[test]
fn descriptors_match_interfaces_and_endpoint_directions() {
    for hid in [false, true] {
        for keyboard in [false, true] {
            let interfaces = Interfaces {
                hid,
                keyboard,
                webusb: false,
            };
            let mut out = [0; 160];
            let n = interfaces.configuration(&mut out);
            assert_eq!(n, 86 + 32 * (hid as usize + keyboard as usize));
            assert_eq!(u16::from_le_bytes([out[2], out[3]]) as usize, n);
            assert_eq!(out[4], interfaces.count());
            let mut offset = 0;
            let mut next_interface = 0;
            let mut eps = 0u8;
            while offset < n {
                let d = &out[offset..offset + out[offset] as usize];
                if d[1] == 4 {
                    assert_eq!(d[2], next_interface);
                    next_interface += 1;
                }
                if d[1] == 5 {
                    assert!(interfaces.endpoint(d[2] as u16));
                    let bit = 1 << ((d[2] & 3) * 2 + (d[2] >> 7));
                    assert_eq!(eps & bit, 0);
                    eps |= bit;
                    assert_eq!(d[4], if d[2] & 3 == 1 { 8 } else { 64 });
                }
                offset += d.len();
            }
            assert_eq!(offset, n);
            assert_eq!(next_interface, interfaces.count());
            assert_eq!(
                eps,
                0xc0 | if hid { 0x30 } else { 0 } | if keyboard { 0x0c } else { 0 }
            );
            for invalid in [4, 0x10, 0x84, 0x100, 0x180, 0xffff] {
                assert!(!interfaces.endpoint(invalid));
            }
        }
    }
}
#[test]
fn standard_request_validation_and_state() {
    let configuration = Configuration::new(Interfaces {
        webusb: false,
        hid: true,
        keyboard: true,
    });
    let mut d = Device::new();
    let mut b = [0; 160];
    assert_eq!(
        d.setup(&configuration, request(0, 9, 1, 0, 0), false, &mut b),
        Reply::Stall
    );
    assert_eq!(
        d.setup(&configuration, request(0, 5, 7, 0, 0), false, &mut b),
        Reply::Address(7)
    );
    assert_eq!(d.address, 0); // only the status acknowledgement commits address
    d.address = 7;
    assert_eq!(
        d.setup(
            &configuration,
            request(DEVICE_OUT, SET_CONFIGURATION, 0, 0, 0),
            false,
            &mut b,
        ),
        Reply::Status
    );
    assert_eq!(
        d.setup(&configuration, request(0, 9, 1, 0, 0), false, &mut b),
        Reply::Configure(true)
    );
    d.configured = true;
    assert_eq!(
        d.setup(
            &configuration,
            request(DEVICE_OUT, SET_CONFIGURATION, 1, 0, 0),
            false,
            &mut b,
        ),
        Reply::Configure(true)
    );
    for s in [
        request(0, 5, 8, 0, 0),
        request(0x80, 9, 1, 0, 0),
        request(0, 9, 2, 0, 0),
        request(0, 9, 1, 1, 0),
        request(0, 9, 1, 0, 1),
        request(2, 3, 0, 0, 0),
        request(2, 3, 0, 0x183, 0),
        request(0, 3, 1, 0, 0),
        request(0x81, 10, 0, 3, 1),
        request(1, 11, 1, 0, 0),
    ] {
        assert_eq!(
            d.setup(&configuration, s, false, &mut b),
            Reply::Stall,
            "{s:?}"
        );
    }
    assert_eq!(
        d.setup(&configuration, request(0x82, 0, 0, 0x83, 2), true, &mut b),
        Reply::Data(2)
    );
    assert_eq!(&b[..2], &[1, 0]);
    assert_eq!(
        d.setup(&configuration, request(2, 1, 0, 0x83, 0), true, &mut b),
        Reply::Halt(0x83, false)
    );
    assert_eq!(
        d.setup(&configuration, request(0x80, 8, 0, 0, 1), false, &mut b),
        Reply::Data(1)
    );
    assert_eq!(b[0], 1);
    d.reset();
    assert!(!d.configured);
    assert_eq!(d.address, 0);
}
#[test]
fn halt_uses_installed_endpoint_directions_and_requires_configuration() {
    for hid in [false, true] {
        for keyboard in [false, true] {
            let configuration = Configuration::new(Interfaces {
                webusb: true,
                hid,
                keyboard,
            });
            let mut d = Device::new();
            d.address = 1;
            let mut out = [0; CONTROL_BUFFER_BYTES];
            for (ep, installed) in [
                (EP_KEYBOARD, keyboard),
                (EP_KEYBOARD_IN, keyboard),
                (EP_HID, hid),
                (EP_HID_IN, hid),
                (EP_CCID, true),
                (EP_CCID_IN, true),
            ] {
                for configured in [false, true] {
                    d.configured = configured;
                    for (operation, halt) in [(CLEAR_FEATURE, false), (SET_FEATURE, true)] {
                        assert_eq!(
                            d.setup(
                                &configuration,
                                request(ENDPOINT_OUT, operation, 0, u16::from(ep), 0),
                                false,
                                &mut out,
                            ),
                            if installed && configured {
                                Reply::Halt(ep, halt)
                            } else {
                                Reply::Stall
                            },
                            "ep={ep:02x} hid={hid} keyboard={keyboard} configured={configured}"
                        );
                    }
                }
            }
        }
    }
}
#[test]
fn hid_idle_leds_and_rejected_class_requests() {
    let configuration = Configuration::new(Interfaces {
        webusb: false,
        hid: true,
        keyboard: true,
    });
    let mut d = Device::new();
    d.address = 1;
    d.configured = true;
    let mut b = [0; 160];
    assert_eq!(
        d.setup(
            &configuration,
            request(0x21, 10, 0x0700, 2, 0),
            false,
            &mut b
        ),
        Reply::Status
    );
    assert_eq!(
        d.setup(&configuration, request(0xa1, 2, 0, 2, 1), false, &mut b),
        Reply::Data(1)
    );
    assert_eq!(b[0], 7);
    assert_eq!(
        d.setup(
            &configuration,
            request(0x21, 9, 0x0200, 2, 1),
            false,
            &mut b
        ),
        Reply::ReceiveLed
    );
    assert_eq!(
        d.setup(
            &configuration,
            request(CLASS_INTERFACE_IN, HID_GET_REPORT, 0x0100, 0, 64),
            false,
            &mut b
        ),
        Reply::Data(DATA_PACKET_BYTES)
    );
    assert_eq!(b[..DATA_PACKET_BYTES], [0; DATA_PACKET_BYTES]);
    assert_eq!(
        d.setup(
            &configuration,
            request(CLASS_INTERFACE_OUT, CCID_ABORT, 0xff00, 1, 0),
            false,
            &mut b
        ),
        Reply::Abort(0xff)
    );
    for s in [
        request(CLASS_INTERFACE_OUT, CCID_ABORT, 0xff01, 1, 0),
        request(CLASS_INTERFACE_OUT, CCID_ABORT, 0xff00, 0, 0),
        request(CLASS_INTERFACE_OUT, CCID_ABORT, 0xff00, 1, 1),
        request(CLASS_INTERFACE_IN, HID_GET_REPORT, 0x0101, 2, 8),
        request(CLASS_INTERFACE_IN, HID_GET_REPORT, 0x0200, 0, 1),
        request(0x21, 9, 0x0200, 0, 1),
        request(0x21, 9, 0x0201, 2, 1),
        request(0x21, 9, 0x0200, 2, 2),
        request(0x21, 10, 0x0701, 2, 0),
        request(0xa1, 2, 2, 2, 1),
        request(0x81, 6, 0x2201, 0, 255),
        request(0xa1, 10, 0, 0, 0),
        request(0x21, 10, 1, 0, 0),
        request(0xa1, 2, 0, 1, 1),
        request(0x21, 11, 0, 2, 0),
    ] {
        assert_eq!(d.setup(&configuration, s, false, &mut b), Reply::Stall);
    }
}

#[test]
fn ccid_queries_require_a_configured_interface_and_room_for_a_dword() {
    let configuration = Configuration::new(Interfaces {
        webusb: false,
        hid: true,
        keyboard: false,
    });
    let mut d = Device::new();
    d.address = 1;
    let mut b = [0; CONTROL_BUFFER_BYTES];
    for (query, value) in [
        (CCID_GET_CLOCK_FREQUENCIES, 3580u32),
        (CCID_GET_DATA_RATES, 9600),
    ] {
        let get = request(CLASS_INTERFACE_IN, query, 0, 1, 256);
        d.configured = false;
        assert_eq!(d.setup(&configuration, get, false, &mut b), Reply::Stall);
        d.configured = true;
        assert_eq!(d.setup(&configuration, get, false, &mut b), Reply::Data(4));
        assert_eq!(b[..4], value.to_le_bytes());
        for invalid in [
            Setup { length: 3, ..get },
            Setup { value: 1, ..get },
            Setup {
                index: 0x101,
                ..get
            },
        ] {
            assert_eq!(
                d.setup(&configuration, invalid, false, &mut b),
                Reply::Stall
            );
        }
    }
}
#[test]
fn control_in_every_length_and_short_termination() {
    for available in 0..=258 {
        for requested in [0, 1, 8, 15, 16, 17, 31, 32, 64, 128, 255, 65535] {
            let mut input = ControlIn::new();
            input.begin(available, requested);
            let n = available.min(requested as usize);
            let mut actual = 0;
            let mut zeros = 0;
            while let Some((offset, len)) = input.next_packet() {
                assert_eq!(offset, actual);
                assert!(len <= 16);
                actual += len;
                if len == 0 {
                    zeros += 1;
                }
            }
            assert_eq!(actual, n);
            assert_eq!(zeros, usize::from(n < requested as usize && n % 16 == 0));
        }
    }
}
#[test]
fn configurations_match_short_apdu_wire_fixtures() {
    let fixtures = [
        include_str!("vectors/usb-config-00.hex"),
        include_str!("vectors/usb-config-01.hex"),
        include_str!("vectors/usb-config-10.hex"),
        include_str!("vectors/usb-config-11.hex"),
    ];
    for (i, hex) in fixtures.iter().enumerate() {
        let interfaces = Interfaces {
            webusb: false,
            hid: i & 2 != 0,
            keyboard: i & 1 != 0,
        };
        let mut out = [0; 160];
        let n = interfaces.configuration(&mut out);
        let expected: Vec<u8> = hex
            .trim()
            .as_bytes()
            .chunks(2)
            .map(|x| u8::from_str_radix(core::str::from_utf8(x).unwrap(), 16).unwrap())
            .collect();
        assert_eq!(&out[..n], &expected);
    }
}

#[test]
fn hid_descriptor_bytes_short_reads_and_unknown_class_requests() {
    let configuration = Configuration::new(Interfaces {
        webusb: false,
        hid: true,
        keyboard: true,
    });
    let mut d = Device::new();
    d.address = 1;
    d.configured = true;
    let mut bytes = [0; 160];
    for (interface, length, prefix) in [(0, 34, [6, 0xd0, 0xf1, 9]), (2, 80, [5, 1, 9, 6])] {
        assert_eq!(
            d.setup(
                &configuration,
                request(0x81, 6, 0x2100, interface, 255),
                false,
                &mut bytes
            ),
            Reply::Data(9)
        );
        assert_eq!(&bytes[..9], &[9, 0x21, 0x11, 1, 0, 1, 0x22, length, 0]);
        assert_eq!(
            d.setup(
                &configuration,
                request(0x81, 6, 0x2200, interface, 255),
                false,
                &mut bytes
            ),
            Reply::Data(length as usize)
        );
        assert_eq!(&bytes[..4], &prefix);
        let setup = request(0x81, 6, 0x2200, interface, 4);
        let Reply::Data(available) = d.setup(&configuration, setup, false, &mut bytes) else {
            panic!("missing report descriptor");
        };
        let mut transfer = ControlIn::new();
        transfer.begin(available, setup.length);
        assert_eq!(transfer.next_packet(), Some((0, 4)));
        assert_eq!(&bytes[..4], &prefix);
        assert_eq!(transfer.next_packet(), None);
        assert_eq!(
            d.setup(
                &configuration,
                request(0x21, 10, 0x1200, interface, 0),
                false,
                &mut bytes
            ),
            Reply::Status
        );
        assert_eq!(
            d.setup(
                &configuration,
                request(0x21, 0xff, 0x1200, interface, 0),
                false,
                &mut bytes
            ),
            Reply::Stall
        );
    }
}
