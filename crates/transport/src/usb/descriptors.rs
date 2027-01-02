// SPDX-License-Identifier: Apache-2.0
//! Const USB 2.0 / HID 1.11 / CCID 1.10 composition, retained in product Flash.
use super::CTAP_HID;

const CONFIGURATION_BYTES: usize = 9;
const INTERFACE_BYTES: usize = 9;
const ENDPOINT_BYTES: usize = 7;
const CCID_CLASS_BYTES: usize = 54;
const HID_DESCRIPTOR_BYTES: usize = 9;
const ENDPOINTS_PER_INTERFACE: usize = 2;
const HID_INTERFACE_BYTES: usize =
    INTERFACE_BYTES + HID_DESCRIPTOR_BYTES + ENDPOINTS_PER_INTERFACE * ENDPOINT_BYTES;
const CCID_INTERFACE_BYTES: usize =
    INTERFACE_BYTES + CCID_CLASS_BYTES + ENDPOINTS_PER_INTERFACE * ENDPOINT_BYTES;
const DESCRIPTOR_CONFIGURATION: u8 = 0x02;
const DESCRIPTOR_INTERFACE: u8 = 0x04;
const DESCRIPTOR_ENDPOINT: u8 = 0x05;
const TRANSFER_BULK: u8 = 0x02;
const TRANSFER_INTERRUPT: u8 = 0x03;
const CLASS_HID: u8 = 0x03;
const CLASS_CCID: u8 = 0x0b;
const CLASS_VENDOR: u8 = 0xff;

/// Endpoint addresses are wire addresses, including the IN direction bit.
#[derive(Clone, Copy)]
pub struct Endpoints {
    pub input: u8,
    pub output: u8,
    pub packet_bytes: u16,
}
#[derive(Clone, Copy)]
pub struct Hid {
    pub descriptor: &'static [u8],
    pub endpoints: Endpoints,
}
#[derive(Clone, Copy)]
pub struct Composition {
    pub ctap: Option<Endpoints>,
    pub webusb_string: Option<u8>,
    pub ccid: Endpoints,
    pub maximum_ccid_message_bytes: u16,
    pub keyboard: Option<Hid>,
}
impl Composition {
    pub const CTAP_INTERFACE: u8 = 0x00;

    pub const fn count(self) -> u8 {
        1 + self.ctap.is_some() as u8
            + self.webusb_string.is_some() as u8
            + self.keyboard.is_some() as u8
    }
    pub const fn webusb(self) -> u8 {
        self.ctap.is_some() as u8
    }
    pub const fn ccid(self) -> u8 {
        self.webusb() + self.webusb_string.is_some() as u8
    }
    pub const fn keyboard(self) -> u8 {
        self.ccid() + 1
    }
}

pub struct Configuration<const CAPACITY: usize> {
    bytes: [u8; CAPACITY],
    length: usize,
}
impl<const CAPACITY: usize> Configuration<CAPACITY> {
    pub const fn new(composition: Composition) -> Self {
        Self::with_ccid_string(composition, 0)
    }
    pub const fn with_ccid_string(composition: Composition, ccid_string: u8) -> Self {
        let length = CONFIGURATION_BYTES
            + CCID_INTERFACE_BYTES
            + HID_INTERFACE_BYTES
                * (composition.ctap.is_some() as usize + composition.keyboard.is_some() as usize)
            + INTERFACE_BYTES * composition.webusb_string.is_some() as usize;
        assert!(length <= CAPACITY && length <= u16::MAX as usize);
        // The assertion above bounds the total descriptor length to u16.
        #[allow(clippy::cast_possible_truncation)]
        let total = (length as u16).to_le_bytes();
        let mut descriptor = Self {
            bytes: [0x00; CAPACITY],
            length: 0,
        };
        // USB 2.0 §9.6.3: length/type, total LE, interfaces, configuration,
        // string, bus-powered attributes, bMaxPower in units of 2 mA (100 mA).
        descriptor.append(&[
            0x09,
            DESCRIPTOR_CONFIGURATION,
            total[0],
            total[1],
            composition.count(),
            0x01,
            0x00,
            0x80,
            0x32,
        ]);
        if let Some(endpoints) = composition.ctap {
            descriptor.hid(Composition::CTAP_INTERFACE, CTAP_HID, endpoints);
        }
        if let Some(string) = composition.webusb_string {
            descriptor.append(&[
                0x09,
                DESCRIPTOR_INTERFACE,
                composition.webusb(),
                0x00,
                0x00,
                CLASS_VENDOR,
                CLASS_VENDOR,
                CLASS_VENDOR,
                string,
            ]);
        }
        descriptor.append(&[
            0x09,
            DESCRIPTOR_INTERFACE,
            composition.ccid(),
            0x00,
            0x02,
            CLASS_CCID,
            0x00,
            0x00,
            ccid_string,
        ]);
        descriptor.ccid(composition.maximum_ccid_message_bytes);
        descriptor.endpoints(composition.ccid, TRANSFER_BULK, 0x00);
        if let Some(keyboard) = composition.keyboard {
            descriptor.hid(
                composition.keyboard(),
                keyboard.descriptor,
                keyboard.endpoints,
            );
        }
        assert!(descriptor.length == length);
        descriptor
    }
    const fn hid(&mut self, interface: u8, hid: &[u8], endpoints: Endpoints) {
        // USB 2.0 §9.6.5: number/alternate/endpoints/class/subclass/protocol/string.
        assert!(hid.len() == HID_DESCRIPTOR_BYTES);
        self.append(&[
            0x09,
            DESCRIPTOR_INTERFACE,
            interface,
            0x00,
            0x02,
            CLASS_HID,
            0x00,
            0x00,
            0x00,
        ]);
        self.append(hid);
        self.endpoints(endpoints, TRANSFER_INTERRUPT, 0x05);
    }
    const fn endpoints(&mut self, endpoints: Endpoints, attributes: u8, interval: u8) {
        let packet = endpoints.packet_bytes.to_le_bytes();
        // USB 2.0 §9.6.6: length/type/address/attributes/packet size LE/interval.
        // Interrupt polling uses 5 ms; full-speed bulk ignores bInterval.
        self.append(&[
            0x07,
            DESCRIPTOR_ENDPOINT,
            endpoints.input,
            attributes,
            packet[0],
            packet[1],
            interval,
            0x07,
            DESCRIPTOR_ENDPOINT,
            endpoints.output,
            attributes,
            packet[0],
            packet[1],
            interval,
        ]);
    }
    const fn ccid(&mut self, maximum_message_bytes: u16) {
        // USB-ICC (ICCD 1.0) Table 5.1-1. Voltage, clock and rate are fixed
        // legacy fields, independent of the ATR and USB transfer speed.
        use canokey_protocol::ccid::{ICCD_CLOCK_KHZ, ICCD_RATE_BPS, ICCD_SHORT_APDU};
        self.append(&[
            0x36, 0x21, 0x10, 0x01, // 54 bytes, functional descriptor, CCID 1.10.
            0x00, 0x01, // Slot zero only, legacy 5 V.
        ]);
        self.append(&0x02u32.to_le_bytes()); // T=1.
        self.append(&ICCD_CLOCK_KHZ.to_le_bytes());
        self.append(&ICCD_CLOCK_KHZ.to_le_bytes());
        self.append(&[0x00]); // No clock table.
        self.append(&ICCD_RATE_BPS.to_le_bytes());
        self.append(&ICCD_RATE_BPS.to_le_bytes());
        self.append(&[0x00]); // No rate table.
        self.append(&254u32.to_le_bytes()); // dwMaxIFSD.
        self.append(&0u32.to_le_bytes()); // No synchronous protocols.
        self.append(&0u32.to_le_bytes()); // No mechanical features.
        self.append(&ICCD_SHORT_APDU.to_le_bytes());
        // Bulk transfer limit includes the ten-byte header.
        self.append(&(maximum_message_bytes as u32).to_le_bytes());
        self.append(&[
            0xff, 0xff, // bClassGetResponse / bClassEnvelope.
            0x00, 0x00, // No LCD.
            0x00, 0x01, // No PIN pad, one busy slot.
        ]);
    }
    const fn append(&mut self, bytes: &[u8]) {
        let mut index = 0;
        while index < bytes.len() {
            self.bytes[self.length] = bytes[index];
            self.length += 1;
            index += 1;
        }
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.length]
    }
    pub fn copy_into(&self, out: &mut [u8; CAPACITY]) -> usize {
        out[..self.length].copy_from_slice(self.as_bytes());
        self.length
    }
}

/// USB 2.0 §9.6.1: per-interface classes and one configuration. Numeric IDs and
/// bcdDevice are little-endian; serial is a product-selected string index.
pub const fn device(
    vendor: u16,
    product: u16,
    release: u16,
    ep0_bytes: u8,
    serial: u8,
) -> [u8; 18] {
    let vendor = vendor.to_le_bytes();
    let product = product.to_le_bytes();
    let release = release.to_le_bytes();
    [
        0x12, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, ep0_bytes, vendor[0], vendor[1], product[0],
        product[1], release[0], release[1], 0x01, 0x02, serial, 0x01,
    ]
}
