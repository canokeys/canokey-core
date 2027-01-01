// SPDX-License-Identifier: Apache-2.0
//! Select the Rust USB controller or an external controller supplied by a host.
#[cfg(feature = "usb-device")]
pub(crate) use super::usb::{ck_usb_configured, ck_usb_receive, ck_usb_submit, ck_usb_tx_idle};

#[cfg(all(test, feature = "usb-hid", not(feature = "usb-device")))]
pub(crate) use super::hid::link::tests::{
    ck_usb_configured, ck_usb_receive, ck_usb_submit, ck_usb_tx_idle,
};

#[cfg(not(any(feature = "usb-device", all(test, feature = "usb-hid"))))]
#[cfg_attr(test, allow(dead_code))]
unsafe extern "C" {
    pub(crate) fn ck_usb_configured() -> u8;
    pub(crate) fn ck_usb_tx_idle(endpoint: u8) -> u8;
    pub(crate) fn ck_usb_submit(endpoint: u8, bytes: *const u8, length: u16, zlp: u8) -> i32;
    pub(crate) fn ck_usb_receive(endpoint: u8);
}

// Only scalar snapshots leave the mask. No controller or mailbox borrow
// survives these queries. Submission and OUT rearming still require ownership.
#[cfg(any(feature = "usb-hid", feature = "usb-keyboard"))]
pub(super) fn configured() -> bool {
    // SAFETY: The board serializes this snapshot with configuration events.
    super::usb_locked(|| unsafe { ck_usb_configured() != 0 })
}

#[cfg(any(feature = "usb-device", feature = "usb-hid", not(test)))]
pub(super) fn tx_idle(ep: u8) -> bool {
    use canokey_protocol::usb::{EP_CCID_IN, EP_HID_IN, EP_KEYBOARD_IN};
    matches!(ep, EP_CCID_IN | EP_HID_IN | EP_KEYBOARD_IN)
        // SAFETY: Query only a data IN bank under the mask. The answer
        // does not confer ownership of the endpoint's previous payload.
        && super::usb_locked(|| unsafe { ck_usb_tx_idle(ep) != 0 })
}

// The controller clock is a read-only sample in both IRQ and foreground
// contexts. Standalone class fixtures use independent clocks.
#[cfg(any(not(test), feature = "usb-device"))]
pub(in crate::transport) fn now() -> u32 {
    // SAFETY: Transport dispatch starts after installation of the board clock.
    unsafe { crate::sys::ck_platform_now() }
}

#[cfg(all(test, feature = "usb-hid", not(feature = "usb-device")))]
pub(in crate::transport) use super::hid::link::tests::now;
