// SPDX-License-Identifier: Apache-2.0
//! US keyboard encoding and completion-driven press/release sequencing.

use canokey_protocol::usb::{EJECT_SENTINEL, KEYBOARD_PACKET_BYTES};

pub type Report = [u8; KEYBOARD_PACKET_BYTES];
const ONSCREEN_TOGGLE: u8 = 0x01;

pub struct Keyboard {
    release_pending: bool,
}
impl Default for Keyboard {
    fn default() -> Self {
        Self::new()
    }
}
impl Keyboard {
    pub const fn new() -> Self {
        Self {
            release_pending: false,
        }
    }
    pub fn release_pending(&self) -> bool {
        self.release_pending
    }
    pub fn ready(&self, endpoint_idle: bool) -> bool {
        endpoint_idle && !self.release_pending
    }
    /// Keep the prepared bytes unchanged through endpoint completion. A failed
    /// submission must retry without consuming another character.
    pub fn prepare(
        &self,
        character: Option<u8>,
        report: &mut Report,
        lookup: impl FnOnce(u8) -> Option<(u8, u8)>,
    ) -> bool {
        report.fill(0);
        if self.release_pending {
            return true;
        }
        if character == Some(EJECT_SENTINEL) {
            report[7] = ONSCREEN_TOGGLE;
            return true;
        }
        let Some((modifier, usage)) = character.and_then(lookup) else {
            return false;
        };
        report[0] = modifier;
        report[2] = usage;
        true
    }
    /// Both ordinary keys and the onscreen toggle use an all-zero release.
    pub fn accepted(&mut self) {
        self.release_pending = !self.release_pending;
    }
}
/// Preserve the legacy QWERTY layout and CR-only Enter convention.
pub fn ascii(ch: u8) -> Option<(u8, u8)> {
    // One packed byte per ASCII value: bit 7 selects left Shift; zero skips.
    let key = *US_ASCII.get(usize::from(ch))?;
    (key != 0).then_some((if key & 0x80 != 0 { 0x02 } else { 0 }, key & 0x7f))
}
const US_ASCII: [u8; 128] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x28, 0x00,
    0x00, // ASCII 00..0f
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, // ASCII 10..1f
    0x2c, 0x9e, 0xb4, 0xa0, 0xa1, 0xa2, 0xa4, 0x34, 0xa6, 0xa7, 0xa5, 0xae, 0x36, 0x2d, 0x37,
    0x38, // ASCII 20..2f
    0x27, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0xb3, 0x33, 0xb6, 0x2e, 0xb7,
    0xb8, // ASCII 30..3f
    0x9f, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f, 0x90, 0x91,
    0x92, // ASCII 40..4f
    0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x2f, 0x31, 0x30, 0xa3,
    0xad, // ASCII 50..5f
    0x35, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11,
    0x12, // ASCII 60..6f
    0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0xaf, 0xb1, 0xb0, 0xb5,
    0x00, // ASCII 70..7f
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn us_layout_ignores_nonprintable_bytes_except_carriage_return() {
        for ch in (0..b' ').chain(0x7f..=0xff) {
            if ch != b'\r' {
                assert_eq!(ascii(ch), None, "{ch}");
            }
        }
    }
}
