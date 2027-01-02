// SPDX-License-Identifier: Apache-2.0
//! Platform imports shared by the serialized runtime and transport adapters.
#[cfg(all(test, feature = "device-runtime", feature = "storage"))]
pub(crate) use crate::runtime::device::tests::hal::{ck_storage_format, ck_storage_init};
#[cfg(all(test, feature = "nfc"))]
pub(crate) use crate::transport::nfc::tests::{
    ck_nfc_io_delay, ck_nfc_io_lock, ck_nfc_io_now, ck_nfc_io_read, ck_nfc_io_schedule,
    ck_nfc_io_select, ck_nfc_io_unlock, ck_nfc_io_write,
};
#[cfg(all(test, feature = "usb-device"))]
pub(crate) use crate::transport::usb::tests::{
    ck_platform_now, ck_usb_dcd_address, ck_usb_dcd_close, ck_usb_dcd_enable_irq, ck_usb_dcd_lock,
    ck_usb_dcd_open, ck_usb_dcd_ready, ck_usb_dcd_receive, ck_usb_dcd_stall, ck_usb_dcd_start,
    ck_usb_dcd_stop, ck_usb_dcd_unlock, ck_usb_dcd_write,
};
unsafe extern "C" {
    #[cfg(all(feature = "device-runtime", not(test)))]
    pub(crate) fn ck_board_prepare();
    #[cfg(all(
        feature = "device-runtime",
        feature = "nfc",
        feature = "usb-device",
        not(test)
    ))]
    pub(crate) fn ck_board_mode_pin() -> u8;
    #[cfg(all(feature = "device-runtime", feature = "nfc", not(test)))]
    pub(crate) fn ck_board_nfc_prepare();
    #[cfg(all(feature = "device-runtime", not(test)))]
    pub(crate) fn ck_board_clock(mode: u8);
    #[cfg(all(feature = "device-runtime", feature = "nfc", not(test)))]
    pub(crate) fn ck_board_nfc_irq_enable();
    #[cfg(all(feature = "device-runtime", feature = "usb-device", not(test)))]
    pub(crate) fn ck_board_usb_ready() -> u8;
    #[cfg(all(feature = "device-runtime", feature = "usb-device", not(test)))]
    pub(crate) fn ck_board_crypto_check(which: u8) -> u32;
    #[cfg(all(
        feature = "device-runtime",
        feature = "nfc",
        feature = "usb-device",
        not(test)
    ))]
    pub(crate) fn ck_board_reset() -> !;
    #[cfg(all(feature = "device-runtime", not(test)))]
    pub(crate) fn ck_board_stack_paint();
    #[cfg(all(feature = "device-runtime", not(test)))]
    pub(crate) fn ck_board_stack_report();
    #[cfg(all(feature = "device-runtime", not(test)))]
    pub(crate) fn ck_platform_led(on: u8);
    #[cfg(any(feature = "device-runtime", feature = "usb-hid"))]
    #[cfg_attr(test, allow(dead_code))]
    pub(crate) fn ck_device_delay(milliseconds: i32);
    #[cfg(all(
        feature = "callback-provider",
        feature = "device-runtime",
        feature = "storage",
        not(test)
    ))]
    pub(crate) fn ck_storage_init() -> i32;
    #[cfg(all(
        feature = "callback-provider",
        feature = "device-runtime",
        feature = "storage",
        not(test)
    ))]
    pub(crate) fn ck_storage_format() -> i32;
    #[cfg(all(feature = "device-runtime", not(test)))]
    pub(crate) fn ck_timer_arm(milliseconds: u16);
    #[cfg(all(feature = "nfc", not(test)))]
    pub(crate) fn ck_nfc_io_lock() -> u32;
    #[cfg(all(feature = "nfc", not(test)))]
    pub(crate) fn ck_nfc_io_unlock(mask: u32);
    #[cfg(all(feature = "nfc", not(test)))]
    pub(crate) fn ck_nfc_io_read(address: u16, out: *mut u8, length: u8) -> i32;
    #[cfg(all(feature = "nfc", not(test)))]
    pub(crate) fn ck_nfc_io_write(address: u16, bytes: *const u8, length: u8) -> i32;
    #[cfg(all(feature = "nfc", not(test)))]
    pub(crate) fn ck_nfc_io_now() -> u32;
    #[cfg(all(feature = "nfc", not(test)))]
    pub(crate) fn ck_nfc_io_select(active: u8);
    #[cfg(all(feature = "nfc", not(test)))]
    pub(crate) fn ck_nfc_io_delay(milliseconds: u16);
    #[cfg(all(feature = "nfc", not(test)))]
    pub(crate) fn ck_nfc_io_schedule(callback: Option<unsafe extern "C" fn()>, milliseconds: u16);
    #[cfg(all(feature = "usb-device", not(test)))]
    pub(crate) fn ck_usb_dcd_start();
    #[cfg(all(feature = "usb-device", not(test)))]
    pub(crate) fn ck_usb_dcd_enable_irq();
    #[cfg(all(feature = "usb-device", not(test)))]
    pub(crate) fn ck_usb_dcd_stop();
    #[cfg(all(feature = "usb-device", not(test)))]
    pub(crate) fn ck_usb_dcd_open(ep: u8);
    #[cfg(all(feature = "usb-device", not(test)))]
    pub(crate) fn ck_usb_dcd_close(ep: u8);
    #[cfg(all(feature = "usb-device", not(test)))]
    pub(crate) fn ck_usb_dcd_stall(ep: u8, halt: u8);
    #[cfg(all(feature = "usb-device", not(test)))]
    pub(crate) fn ck_usb_dcd_address(address: u8);
    #[cfg(all(feature = "usb-device", not(test)))]
    pub(crate) fn ck_usb_dcd_receive(ep: u8);
    #[cfg(all(feature = "usb-device", not(test)))]
    // Synchronous packet copy. The driver retains no pointer on success
    // or failure and accepts a null pointer for a zero-length packet.
    pub(crate) fn ck_usb_dcd_write(ep: u8, bytes: *const u8, length: u16) -> u8;
    #[cfg(all(feature = "usb-device", not(test)))]
    pub(crate) fn ck_usb_dcd_ready(ready: u8);
    #[cfg(any(feature = "usb-ccid", feature = "usb-hid", feature = "usb-keyboard"))]
    #[cfg_attr(test, allow(dead_code))]
    #[cfg(not(all(test, feature = "usb-device")))]
    pub(crate) fn ck_usb_dcd_lock() -> u32;
    #[cfg(any(feature = "usb-ccid", feature = "usb-hid", feature = "usb-keyboard"))]
    #[cfg_attr(test, allow(dead_code))]
    #[cfg(not(all(test, feature = "usb-device")))]
    pub(crate) fn ck_usb_dcd_unlock(mask: u32);
    #[cfg(feature = "usb-keyboard")]
    pub(crate) fn ck_platform_touched() -> u8;
    #[cfg(any(
        feature = "usb-ccid",
        feature = "usb-hid",
        feature = "usb-webusb",
        feature = "usb-keyboard"
    ))]
    #[cfg_attr(test, allow(dead_code))]
    #[cfg(not(all(test, feature = "usb-device")))]
    pub(crate) fn ck_platform_now() -> u32;
}

#[cfg(all(
    feature = "ctap",
    any(
        feature = "callback-provider",
        all(test, any(feature = "nfc", feature = "usb-ccid", feature = "usb-hid"))
    )
))]
unsafe extern "C" {
    pub(crate) fn pke_buffer_size() -> usize;
    pub(crate) fn pke_buffer_acquire(owner: u8) -> i32;
    pub(crate) fn pke_buffer_release(owner: u8) -> i32;
    pub(crate) fn pke_buffer_clear() -> i32;
    pub(crate) fn pke_buffer_read(offset: usize, out: *mut u8, length: usize) -> i32;
    pub(crate) fn pke_buffer_write(offset: usize, input: *const u8, length: usize) -> i32;
}
