// SPDX-License-Identifier: Apache-2.0
// OpenPGP and PIV accept a tap for a fixed interval after NFC power-on.
// This does not consume the one-shot credential / factory reset grant.
const NFC_TOUCH_WINDOW_MS: u32 = 15_000;

pub fn wait(
    last: &mut Option<u32>,
    duration_ms: u32,
    presence: &mut crate::runtime::presence::Request,
    device: &mut (impl crate::platform_api::Device + ?Sized),
) -> bool {
    if device.contactless() {
        // Record the attempt and check cancellation before sampling the boot
        // clock. Neither a cached gesture nor a new APDU can extend the tap.
        return presence.wait(device) && device.uptime_ms() < NFC_TOUCH_WINDOW_MS;
    }
    let now = device.now();
    if duration_ms != 0 && last.is_some_and(|last| now.wrapping_sub(last) < duration_ms) {
        return true;
    }
    if !presence.wait(device) {
        return false;
    }
    *last = Some(device.now());
    true
}
