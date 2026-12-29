// SPDX-License-Identifier: Apache-2.0
//! Boot, mode and main-loop policy. Board callbacks perform hardware actions;
//! none may borrow Core. Settings notifications touch disjoint device state.
use canokey_core::runtime::config;
#[cfg(test)]
pub(crate) mod tests;
#[cfg(all(not(test), feature = "usb-device"))]
use crate::entry::usb::service as service_usb;
use crate::entry::{FirmwareProvider, Provider};
#[cfg(not(test))]
use crate::{entry::engine, sys as hal, transport};
#[cfg(all(test, feature = "usb-device"))]
use tests::transport::usb::service as service_usb;
#[cfg(test)]
use tests::{abi::engine, hal, transport};
// Stable u8 board ABI; keep values aligned with the CIU platform/board/board.h.
#[cfg(feature = "usb-device")]
const CLOCK_USB_STARTUP: u8 = 0;
const CLOCK_CONTACTLESS: u8 = 1;
#[cfg(feature = "usb-device")]
const CLOCK_USB_OPERATING: u8 = 2;
// ck_board_crypto_check ABI in the CIU platform/board/board.h: RNG=0, SM4=1, PKE=2.
// Keep the count aligned with CK_BOARD_CRYPTO_CHECK_COUNT when adding a check.
#[cfg(feature = "usb-device")]
const CRYPTO_CHECK_COUNT: u8 = 3;
use hal::ck_board_clock;
#[cfg(feature = "usb-device")]
use hal::ck_board_crypto_check;
#[cfg(all(feature = "nfc", feature = "usb-device"))]
use hal::ck_board_mode_pin;
#[cfg(feature = "nfc")]
use hal::ck_board_nfc_irq_enable;
use hal::ck_board_prepare;
#[cfg(all(feature = "nfc", feature = "usb-device"))]
use hal::ck_board_reset;
use hal::ck_board_stack_paint;
use hal::ck_board_stack_report;
#[cfg(feature = "usb-device")]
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
        #[cfg(feature = "usb-device")]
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
        #[cfg(feature = "usb-device")]
        {
            transport::usb::progress::<P>()
        }
        #[cfg(not(feature = "usb-device"))]
        {
            transport::nfc::ck_nfc_progress()
        }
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
        // SAFETY: Boot stopped before the main loop.
        Stop::Blink(on, off) => unsafe { blink(on, off) },
        #[cfg(all(feature = "nfc", feature = "usb-device"))]
        // SAFETY: The device main loop owns the board startup and executes with its callbacks installed.
        Stop::Reset => unsafe { ck_board_reset() },
        #[cfg(test)]
        Stop::Iteration => panic!("bounded device run is test-only"),
    }
}
// Startup diagnostics, in milliseconds on/off.
const BOOT_FAILURE: Stop = Stop::Blink(10, 1000);
#[cfg(feature = "usb-device")]
const FAST_BLINK: Stop = Stop::Blink(50, 50);
#[derive(Debug, PartialEq, Eq)]
enum Stop {
    Blink(i32, i32),
    #[cfg(all(feature = "nfc", feature = "usb-device"))]
    Reset,
    #[cfg(test)]
    Iteration,
}
#[cfg(all(feature = "nfc", feature = "usb-device"))]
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
/// Boot: select the transport, start storage and applets, then serve the
/// selected transport until reset. Every early stop blinks the board LED.
unsafe fn run_with<P: FirmwareProvider>(mode_at_boot: bool) -> Stop {
    // SAFETY: The device main loop owns the board startup and executes with its callbacks installed.
    unsafe {
        ck_board_prepare();
        let stored = engine::boot_flags::<P>();
        // Sample the supply before Flash I/O. Recovery can re-enable NFC
        // even when the old page is intact and requests USB only.
        let nfc_mode = select_transport(stored.unwrap_or(config::DEFAULT_FLAGS), mode_at_boot);
        #[cfg(feature = "storage")]
        let stored = mount::<P>(stored);
        let Ok(flags) = stored else {
            return BOOT_FAILURE;
        };
        if engine::install::<P>() != 0 {
            return BOOT_FAILURE;
        }
        // Installation publishes the final settings after any reset replay.
        #[cfg(all(feature = "nfc", feature = "usb-device"))]
        let nfc_mode = if (flags ^ SETTINGS) & config::NFC != 0 {
            select_transport(SETTINGS, mode_at_boot)
        } else {
            nfc_mode
        };
        if let Err(stop) = start::<P>(flags) {
            return stop;
        }
        #[cfg(feature = "nfc")]
        if nfc_mode {
            return serve_nfc::<P>(mode_at_boot);
        }
        #[cfg(not(feature = "nfc"))]
        let _ = nfc_mode;
        #[cfg(feature = "usb-device")]
        return serve_usb::<P>(mode_at_boot);
        // Contactless-only boards always select NFC above.
        #[cfg(not(feature = "usb-device"))]
        BOOT_FAILURE
    }
}
/// Latch the transport and its clock before storage starts.
unsafe fn select_transport(flags: u32, mode_at_boot: bool) -> bool {
    #[cfg(not(all(feature = "nfc", feature = "usb-device")))]
    let _ = (flags, mode_at_boot);
    // SAFETY: Boot runs before any IRQ or transport that reads these settings.
    unsafe {
        #[cfg(all(feature = "nfc", feature = "usb-device"))]
        let nfc_mode = {
            SETTINGS = flags;
            detect_nfc(mode_at_boot)
        };
        #[cfg(all(feature = "nfc", not(feature = "usb-device")))]
        let nfc_mode = true;
        #[cfg(not(feature = "nfc"))]
        let nfc_mode = false;
        #[cfg(feature = "nfc")]
        transport::nfc::ck_nfc_set_mode(nfc_mode as u8);
        #[cfg(feature = "usb-device")]
        ck_board_clock(if nfc_mode {
            CLOCK_CONTACTLESS
        } else {
            CLOCK_USB_STARTUP
        });
        #[cfg(not(feature = "usb-device"))]
        ck_board_clock(CLOCK_CONTACTLESS);
        nfc_mode
    }
}
/// An interrupted page erase can look like a new device. Never format until
/// the mounted volume excludes a reset, or the board proves it is unformatted.
#[cfg(feature = "storage")]
unsafe fn mount<P: FirmwareProvider>(
    stored: Result<u32, canokey_platform_api::StorageError>,
) -> Result<u32, canokey_platform_api::StorageError> {
    use canokey_platform_api::StorageError;
    // SAFETY: Boot exclusively owns storage until installation completes.
    unsafe {
        match P::storage_mount() {
            Ok(()) => {
                if stored.is_ok_and(|flags| flags & config::INITIALIZED != 0) {
                    return stored;
                }
                if engine::pending_reset::<P>()? {
                    return Ok(config::DEFAULT_FLAGS | config::INITIALIZED);
                }
            }
            Err(StorageError::Missing) => (),
            Err(e) => return Err(e),
        }
        let flags = stored?;
        if flags & config::INITIALIZED != 0 {
            return Err(StorageError::Unavailable);
        }
        P::storage_format()?;
        P::storage_mount()?;
        Ok(flags)
    }
}
/// Prepare the NFC chip. A first boot records initialization.
unsafe fn start<P: FirmwareProvider>(flags: u32) -> Result<(), Stop> {
    #[cfg(not(feature = "storage"))]
    let _ = flags;
    #[cfg(feature = "nfc")]
    // SAFETY: Boot exclusively owns the NFC chip and settings.
    unsafe {
        hal::ck_board_nfc_prepare();
        if !P::NFC_EEPROM_PROVISIONED_BY_BOOTLOADER && transport::nfc::ck_nfc_configure() != 0 {
            return Err(BOOT_FAILURE);
        }
        // Only a board with another interface may silence its NFC front end.
        #[cfg(feature = "usb-device")]
        if SETTINGS & config::NFC == 0 && transport::nfc::ck_nfc_silence() != 0 {
            return Err(BOOT_FAILURE);
        }
    }
    #[cfg(feature = "storage")]
    if flags & config::INITIALIZED == 0 {
        // The config commit verifies the entire page before returning.
        if engine::mark_initialized::<P>().is_err() {
            return Err(BOOT_FAILURE);
        }
        // Wired products acknowledge provisioning until power is removed.
        #[cfg(feature = "usb-device")]
        return Err(FAST_BLINK);
    }
    Ok(())
}
#[cfg(feature = "nfc")]
unsafe fn serve_nfc<P: FirmwareProvider>(mode_at_boot: bool) -> Stop {
    #[cfg(not(feature = "usb-device"))]
    let _ = mode_at_boot;
    // SAFETY: The main loop owns the NFC transport after boot.
    unsafe {
        transport::nfc::init::<P>();
        ck_board_nfc_irq_enable();
        ck_board_stack_paint();
        #[cfg_attr(test, allow(clippy::never_loop))]
        loop {
            transport::nfc::poll::<P>();
            // A dual-interface board resets when its USB supply returns.
            #[cfg(feature = "usb-device")]
            if !mode_at_boot && ck_board_mode_pin() == 0 {
                return Stop::Reset;
            }
            ck_board_stack_report();
            #[cfg(test)]
            return Stop::Iteration;
        }
    }
}
#[cfg(feature = "usb-device")]
unsafe fn serve_usb<P: FirmwareProvider>(mode_at_boot: bool) -> Stop {
    #[cfg(not(feature = "nfc"))]
    let _ = mode_at_boot;
    // SAFETY: The main loop owns the USB transports after boot.
    unsafe {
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
                return FAST_BLINK;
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
            // Resets and reconfiguration can recur after enumeration. Only
            // the full service acknowledges the generation and rearms OUT.
            service_usb::<P>();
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
