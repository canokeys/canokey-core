// SPDX-License-Identifier: Apache-2.0
//! Boot, mode and main-loop policy. Board callbacks perform hardware actions;
//! none may borrow Core. Settings notifications touch disjoint device state.
use canokey_core::runtime::config;
#[cfg(test)]
pub(crate) mod tests;
#[cfg(not(test))]
use crate::entry::usb::service as service_usb;
use crate::entry::{FirmwareProvider, Provider};
#[cfg(not(test))]
use crate::{entry::engine, sys as hal, transport};
#[cfg(test)]
use tests::transport::usb::service as service_usb;
#[cfg(test)]
use tests::{abi::engine, hal, transport};
// Stable u8 board ABI; keep values aligned with the CIU platform/board/board.h.
const CLOCK_USB_STARTUP: u8 = 0;
const CLOCK_CONTACTLESS: u8 = 1;
const CLOCK_USB_OPERATING: u8 = 2;
// ck_board_crypto_check ABI in the CIU platform/board/board.h: RNG=0, SM4=1, PKE=2.
// Keep the count aligned with CK_BOARD_CRYPTO_CHECK_COUNT when adding a check.
const CRYPTO_CHECK_COUNT: u8 = 3;
use hal::ck_board_clock;
use hal::ck_board_crypto_check;
#[cfg(feature = "nfc")]
use hal::ck_board_mode_pin;
#[cfg(feature = "nfc")]
use hal::ck_board_nfc_irq_enable;
use hal::ck_board_prepare;
#[cfg(feature = "nfc")]
use hal::ck_board_reset;
use hal::ck_board_stack_paint;
use hal::ck_board_stack_report;
use hal::ck_board_usb_ready;
use hal::ck_device_delay;
use hal::ck_platform_led;
static mut SETTINGS: u32 = config::DEFAULT_FLAGS;
///
/// # Safety
/// Use the serialized device loop with the board LED callback installed.
pub unsafe fn ck_device_led_idle() {
    // SAFETY: The serialized device loop owns these board callbacks and settings.
    unsafe {
        #[cfg(feature = "nfc")]
        if transport::nfc::is_nfc() != 0 {
            return;
        }
        ck_platform_led(u8::from(SETTINGS & config::LED != 0));
    }
}
///
/// # Safety
/// Use the serialized device loop. Board settings callbacks must not enter Core.
pub unsafe fn ck_device_settings(flags: u32) {
    // SAFETY: The serialized device loop owns these board callbacks and settings.
    unsafe {
        SETTINGS = flags;
        transport::usb::ck_usb_set_landing(u8::from(flags & config::WEBUSB != 0));
        ck_device_led_idle();
    }
}
///
/// # Safety
/// Use the installed Provider on the serialized device loop. Progress may run while Core is borrowed.
pub unsafe fn progress<P: Provider>() -> u8 {
    // SAFETY: The serialized device loop owns these board callbacks and settings.
    unsafe {
        ck_device_delay(1);
        transport::usb::progress::<P>()
    }
}
// Fatal/first-boot diagnostics deliberately use the raw LED, including NFC.
unsafe fn blink(on_ms: i32, off_ms: i32) -> ! {
    loop {
        // SAFETY: The device main loop owns the board startup and executes with its callbacks installed.
        unsafe {
            ck_platform_led(1);
            ck_device_delay(on_ms);
            ck_platform_led(0);
            ck_device_delay(off_ms);
        }
    }
}
///
/// # Safety
/// Invoke once from the board main loop with exclusive ownership of startup and the installed Provider.
pub unsafe fn main<P: FirmwareProvider>() -> ! {
    // SAFETY: The device main loop owns the board startup and executes with its callbacks installed.
    match unsafe { run_with::<P>(P::NFC_MODE_AT_BOOT) } {
        // SAFETY: The device main loop owns the board startup and executes with its callbacks installed.
        Stop::Blink(on, off) => unsafe { blink(on, off) },
        #[cfg(feature = "nfc")]
        // SAFETY: The device main loop owns the board startup and executes with its callbacks installed.
        Stop::Reset => unsafe { ck_board_reset() },
        #[cfg(test)]
        Stop::Iteration => panic!("bounded device run is test-only"),
    }
}
#[derive(Debug, PartialEq, Eq)]
enum Stop {
    Blink(i32, i32),
    #[cfg(feature = "nfc")]
    Reset,
    #[cfg(test)]
    Iteration,
}
// Tests call this Rust runner directly; no panic/unwind crosses the C entrypoint.
// Only the full device profile exercises it (see tests.rs).
#[cfg(test)]
#[cfg_attr(
    not(all(
        feature = "storage",
        feature = "nfc",
        feature = "usb-hid",
        feature = "usb-keyboard",
        feature = "usb-webusb"
    )),
    allow(dead_code)
)]
unsafe fn run() -> Stop {
    // SAFETY: The device main loop owns the board startup and executes with its callbacks installed.
    unsafe { run_with::<crate::callback_provider::CallbackProvider>(false) }
}
#[cfg(feature = "nfc")]
unsafe fn detect_nfc(mode_at_boot: bool) -> bool {
    // SAFETY: The device main loop owns the board startup and executes with its callbacks installed.
    unsafe {
        if SETTINGS & config::NFC == 0 {
            return false;
        }
        if mode_at_boot {
            ck_board_mode_pin() != 0
        } else {
            canokey_transport::mode::detect_contactless(
                || hal::ck_platform_now(),
                || ck_board_mode_pin() != 0,
            )
        }
    }
}
unsafe fn run_with<P: FirmwareProvider>(mode_at_boot: bool) -> Stop {
    #[cfg(not(feature = "nfc"))]
    let _ = mode_at_boot;
    // SAFETY: The device main loop owns the board startup and executes with its callbacks installed.
    unsafe {
        ck_board_prepare();
        let stored_flags = engine::boot_flags::<P>();
        let readable = stored_flags.is_ok();
        #[cfg(any(feature = "storage", feature = "nfc"))]
        let flags = stored_flags.unwrap_or(config::DEFAULT_FLAGS | config::INITIALIZED);
        #[cfg(feature = "nfc")]
        let nfc_mode = {
            SETTINGS = flags;
            readable && detect_nfc(mode_at_boot)
        };
        #[cfg(not(feature = "nfc"))]
        let nfc_mode = false;
        #[cfg(feature = "nfc")]
        transport::nfc::ck_nfc_set_mode(nfc_mode as u8);
        ck_board_clock(if nfc_mode {
            CLOCK_CONTACTLESS
        } else {
            CLOCK_USB_STARTUP
        });
        if !readable {
            return Stop::Blink(10, 1000);
        }
        #[cfg(feature = "storage")]
        {
            // Only a known uninitialized page permits formatting. Mount errors
            // on provisioned devices are never permission to erase credentials.
            if flags & config::INITIALIZED == 0 && P::storage_format().is_err() {
                return Stop::Blink(10, 1000);
            }
            if P::storage_mount().is_err() {
                return Stop::Blink(10, 1000);
            }
        }
        if engine::install::<P>() != 0 {
            return Stop::Blink(10, 1000);
        }
        #[cfg(feature = "nfc")]
        {
            hal::ck_board_nfc_prepare();
            if transport::nfc::ck_nfc_configure() != 0 {
                return Stop::Blink(10, 1000);
            }
            if flags & config::NFC == 0 && transport::nfc::ck_nfc_silence() != 0 {
                return Stop::Blink(10, 1000);
            }
        }
        #[cfg(feature = "storage")]
        if flags & config::INITIALIZED == 0 {
            if engine::mark_initialized::<P>().is_err() {
                return Stop::Blink(10, 1000);
            }
            // Match product first-boot acknowledgement. Power-cycle reloads
            // programmed chip EEPROM and starts the provisioned device.
            return Stop::Blink(50, 50);
        }
        #[cfg(feature = "nfc")]
        if nfc_mode {
            transport::nfc::init::<P>();
            ck_board_nfc_irq_enable();
            ck_board_stack_paint();
            #[cfg_attr(test, allow(clippy::never_loop))]
            loop {
                transport::nfc::poll::<P>();
                if !mode_at_boot && ck_board_mode_pin() == 0 {
                    return Stop::Reset;
                }
                ck_board_stack_report();
                #[cfg(test)]
                return Stop::Iteration;
            }
        }
        transport::usb::init();
        while ck_board_usb_ready() == 0 {
            #[cfg(feature = "nfc")]
            if !mode_at_boot && detect_nfc(false) {
                return Stop::Reset;
            }
            service_usb::<P>();
        }
        ck_board_clock(CLOCK_USB_OPERATING);
        for primitive in 0..CRYPTO_CHECK_COUNT {
            if ck_board_crypto_check(primitive) != 0 {
                return Stop::Blink(50, 50);
            }
        }
        ck_device_led_idle();
        ck_board_stack_paint();
        #[cfg_attr(test, allow(clippy::never_loop))]
        loop {
            #[cfg(feature = "nfc")]
            if !mode_at_boot && detect_nfc(false) {
                return Stop::Reset;
            }
            #[cfg(feature = "ctap")]
            P::sample_presence();
            #[cfg(feature = "usb-hid")]
            let _ = transport::hid::link::poll::<P>();
            transport::ccid::poll::<P>();
            #[cfg(feature = "usb-keyboard")]
            transport::keyboard::poll_provider::<P>();
            #[cfg(feature = "usb-webusb")]
            transport::webusb::poll::<P>();
            ck_board_stack_report();
            #[cfg(test)]
            return Stop::Iteration;
        }
    }
}

#[cfg(feature = "platform-serial")]
///
/// # Safety
/// `out` must point to four writable bytes. Use the installed Provider on the serialized device loop.
pub unsafe fn serial<P: Provider>(out: *mut u8) {
    if out.is_null() {
        return;
    }
    // Device callbacks may only read this independent raw config page. No
    // reentry into Core, LittleFS cache, crypto or the caller's workspace.
    let serial = P::with_platform(|p| config::serial(p.storage));
    // SAFETY: The caller provides the four writable serial bytes required by the board ABI.
    unsafe {
        core::ptr::copy_nonoverlapping(serial.as_ptr(), out, 4);
    }
}
