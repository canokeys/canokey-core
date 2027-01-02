// SPDX-License-Identifier: Apache-2.0
//! CanoKey USB composition and discovery policy for the shared control runtime.
pub mod bos;
pub mod descriptors;
use canokey_protocol::usb::*;
pub use canokey_transport::usb::ControlIn;
use canokey_transport::usb::{Configuration as ControlConfiguration, Hid, Profile};
use descriptors::Configuration;
pub type Reply = canokey_transport::usb::Reply<bos::Descriptor>;
pub type Device = canokey_transport::usb::Device<CanoKey, CONTROL_BUFFER_BYTES>;

/// Bound each pending APDU output phase, excluding command execution and
/// completed GET RESPONSE continuations. Polling status never renews a reply.
pub const REPLY_TIMEOUT_MS: u32 = 30_000;

const PRODUCT: &[u8] = match option_env!("CANOKEY_USB_PRODUCT") {
    Some(product) => product.as_bytes(),
    None => b"CanoKey Dev",
};
const MANUFACTURER: &[u8] = b"ACentauri";
const WEBUSB: &[u8] = b"WebUSB";
/// Keep only mutable descriptors in RAM. Preserve the normal USB string
/// limit even when a board supplies a longer custom product name.
pub const CONTROL_SCRATCH_BYTES: usize = {
    let mut bytes = descriptors::DEVICE.len();
    let mut i = 0;
    let strings = [PRODUCT, MANUFACTURER, WEBUSB];
    while i < strings.len() {
        let length = 2 + 2 * strings[i].len();
        if bytes < length {
            bytes = length;
        }
        i += 1;
    }
    assert!(bytes >= EP0_PACKET_BYTES);
    assert!(KEYBOARD_PACKET_BYTES <= EP0_PACKET_BYTES);
    if bytes > CONTROL_BUFFER_BYTES {
        CONTROL_BUFFER_BYTES
    } else {
        bytes
    }
};

pub struct CanoKey {
    idle: [u8; 2],
    pub leds: u8,
    // USB is ready at boot with a zero-initialized policy.
    landing_disabled: bool,
}
impl CanoKey {
    pub fn keyboard_idle_ms(&self) -> u32 {
        u32::from(self.idle[1]) * HID_IDLE_UNIT_MS
    }
    pub fn reset_hid(&mut self, keyboard: bool) {
        self.idle[usize::from(keyboard)] = 0;
        if keyboard {
            self.leds = 0;
        }
    }
    pub fn set_landing(&mut self, enabled: bool) {
        self.landing_disabled = !enabled;
    }
}
impl Profile<CONTROL_BUFFER_BYTES> for CanoKey {
    type Configuration = Configuration;
    type Descriptor = bos::Descriptor;
    const INITIAL: Self = Self {
        idle: [0x00; 2],
        leds: 0x00,
        landing_disabled: false,
    };
    const DEVICE: &'static [u8] = descriptors::DEVICE;
    fn reset(&mut self) {
        let landing_disabled = self.landing_disabled;
        *self = Self::INITIAL;
        self.landing_disabled = landing_disabled;
    }
    fn string(index: u8, configuration: &Configuration) -> Option<&'static [u8]> {
        match index {
            STRING_MANUFACTURER => Some(MANUFACTURER),
            STRING_PRODUCT => Some(PRODUCT),
            STRING_WEBUSB if configuration.interfaces().webusb => Some(WEBUSB),
            _ => None,
        }
    }
    fn idle(&mut self, slot: usize) -> &mut u8 {
        &mut self.idle[slot]
    }
    fn discovery(&self, configuration: &Configuration, setup: Setup) -> Option<bos::Descriptor> {
        let interfaces = configuration.interfaces();
        if !interfaces.webusb {
            return None;
        }
        bos::Descriptor::request(setup, interfaces.webusb()).map(|descriptor| {
            if descriptor == bos::Descriptor::Bos && self.landing_disabled {
                bos::Descriptor::BosWithoutLanding
            } else {
                descriptor
            }
        })
    }
}
impl ControlConfiguration<CONTROL_BUFFER_BYTES> for Configuration {
    fn ccid(&self) -> u8 {
        self.interfaces().ccid()
    }
    fn count(&self) -> u8 {
        self.interfaces().count()
    }
    fn endpoint(&self, address: u16) -> bool {
        self.interfaces().endpoint(address)
    }
    fn copy_into(&self, out: &mut [u8; CONTROL_BUFFER_BYTES]) -> usize {
        self.copy_into(out)
    }
    fn usb_210(&self) -> bool {
        self.interfaces().webusb
    }
    fn hid(&self, interface: u16) -> Option<Hid> {
        let slot = self.interfaces().hid_interface(interface)?;
        Some(if slot == 1 {
            Hid {
                idle_slot: 1,
                descriptor: descriptors::KEYBOARD_HID,
                report: descriptors::KEYBOARD_REPORT,
                keyboard_leds: true,
            }
        } else {
            Hid {
                idle_slot: 0,
                descriptor: descriptors::CTAP_HID,
                report: descriptors::CTAP_REPORT,
                keyboard_leds: false,
            }
        })
    }
}
