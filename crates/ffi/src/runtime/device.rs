// SPDX-License-Identifier: Apache-2.0
//! Boot, mode and main-loop policy. Board callbacks perform hardware actions;
//! none may borrow Core. Settings notifications touch disjoint device state.
use canokey_core::runtime::config;
use core::sync::atomic::{AtomicU32, Ordering::Relaxed};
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
// Only the flags themselves are shared. No other memory is published by
// this snapshot, and all hardware side effects still run on the device loop.
static SETTINGS: AtomicU32 = AtomicU32::new(config::DEFAULT_FLAGS);
///
/// # Safety
/// Use the serialized device loop with the board LED callback installed.
pub unsafe fn ck_device_led_idle() {
    #[cfg(feature = "nfc")]
    if transport::nfc::is_nfc() != 0 {
        return;
    }
    let enabled = SETTINGS.load(Relaxed) & config::LED != 0;
    // SAFETY: The device loop has a live board LED callback.
    unsafe { ck_platform_led(u8::from(enabled)) };
}
///
/// # Safety
/// Use the serialized device loop. Board settings callbacks must not enter Core.
pub unsafe fn ck_device_settings(flags: u32) {
    SETTINGS.store(flags, Relaxed);
    // SAFETY: The serialized settings notification updates only the USB
    // landing page and idle LED. Neither callback may enter Core.
    unsafe {
        #[cfg(feature = "usb-device")]
        transport::usb::ck_usb_set_landing(u8::from(flags & config::WEBUSB != 0));
        ck_device_led_idle();
    }
}
///
/// # Safety
/// Use the installed Provider on the serialized device loop. Progress may run while Core is borrowed.
pub unsafe fn progress<P: Provider>() -> u8 {
    // SAFETY: The board is initialized. Progress uses only the transport
    // mailboxes and never borrows the executing Core.
    unsafe {
        ck_device_delay(1);
        #[cfg(feature = "usb-device")]
        return transport::usb::progress::<P>();
        #[cfg(not(feature = "usb-device"))]
        return transport::nfc::ck_nfc_progress();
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
    match unsafe { Boot::<P>::prepare() }.run(P::NFC_MODE_AT_BOOT) {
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
// Only prepare creates this owner. The Provider stays fixed through boot.
// Entering either transport consumes it, so selection and mounting cannot
// run again once that transport starts accepting interrupts.
struct Boot<P>(core::marker::PhantomData<*mut P>);

impl<P: FirmwareProvider> Boot<P> {
    /// # Safety
    /// Enter once with exclusive startup access, installed board callbacks
    /// and the Provider that will own the device for the rest of this boot.
    unsafe fn prepare() -> Self {
        // SAFETY: No device service or transport IRQ is active at startup.
        unsafe { ck_board_prepare() };
        Self(core::marker::PhantomData)
    }

    #[cfg(all(feature = "nfc", feature = "usb-device"))]
    fn detect_nfc(&self, mode_at_boot: bool) -> bool {
        if SETTINGS.load(Relaxed) & config::NFC == 0 {
            return false;
        }
        // SAFETY: The board has been prepared. On boards sharing the pin with
        // USB, the caller samples only once, before enabling the pull-up.
        let contactless = || unsafe { ck_board_mode_pin() != 0 };
        if mode_at_boot {
            contactless()
        } else {
            // SAFETY: The board clock is running throughout the observation window.
            canokey_transport::mode::detect_contactless(
                || unsafe { hal::ck_platform_now() },
                contactless,
            )
        }
    }

    fn run(mut self, mode_at_boot: bool) -> Stop {
        let stored = engine::boot_flags::<P>();
        // Sample the supply before Flash I/O. Recovery can re-enable NFC
        // even when the old page is intact and requests USB only.
        #[cfg(all(feature = "nfc", feature = "usb-device"))]
        SETTINGS.store(stored.unwrap_or(config::DEFAULT_FLAGS), Relaxed);
        let nfc_mode = self.select_transport(mode_at_boot);
        #[cfg(feature = "storage")]
        let stored = self.mount(stored);
        let Ok(flags) = stored else {
            return BOOT_FAILURE;
        };
        // SAFETY: This is the first Core entry with the installed Provider.
        if unsafe { engine::install::<P>() } != 0 {
            return BOOT_FAILURE;
        }
        // Installation publishes the final settings after any reset replay.
        #[cfg(all(feature = "nfc", feature = "usb-device"))]
        let nfc_mode = if (flags ^ SETTINGS.load(Relaxed)) & config::NFC != 0 {
            self.select_transport(mode_at_boot)
        } else {
            nfc_mode
        };
        if let Err(stop) = self.start(flags) {
            return stop;
        }
        #[cfg(feature = "nfc")]
        if nfc_mode {
            return self.serve_nfc(mode_at_boot);
        }
        #[cfg(not(feature = "nfc"))]
        let _ = nfc_mode;
        #[cfg(feature = "usb-device")]
        return self.serve_usb(mode_at_boot);
        // Contactless-only boards always select NFC above.
        #[cfg(not(feature = "usb-device"))]
        BOOT_FAILURE
    }
    /// Latch the transport and its clock before storage starts.
    fn select_transport(&mut self, mode_at_boot: bool) -> bool {
        #[cfg(all(feature = "nfc", feature = "usb-device"))]
        let nfc_mode = self.detect_nfc(mode_at_boot);
        #[cfg(not(all(feature = "nfc", feature = "usb-device")))]
        let nfc_mode = {
            let _ = mode_at_boot;
            cfg!(feature = "nfc")
        };
        #[cfg(feature = "usb-device")]
        let clock = if nfc_mode {
            CLOCK_CONTACTLESS
        } else {
            CLOCK_USB_STARTUP
        };
        #[cfg(not(feature = "usb-device"))]
        let clock = CLOCK_CONTACTLESS;
        // SAFETY: Both transports are stopped while boot latches the mode and clock.
        unsafe {
            #[cfg(feature = "nfc")]
            transport::nfc::ck_nfc_set_mode(u8::from(nfc_mode));
            ck_board_clock(clock);
        }
        nfc_mode
    }
    /// An interrupted page erase can look like a new device. Never format until
    /// the mounted volume excludes a reset, or the board proves it is unformatted.
    #[cfg(feature = "storage")]
    fn mount(
        &mut self,
        stored: Result<u32, canokey_platform_api::StorageError>,
    ) -> Result<u32, canokey_platform_api::StorageError> {
        use canokey_platform_api::StorageError;
        // SAFETY: Boot exclusively owns storage until installation completes.
        match unsafe { P::storage_mount() } {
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
        // SAFETY: No reset or record handle is live and storage remains exclusive.
        unsafe {
            P::storage_format()?;
            P::storage_mount()?;
        }
        Ok(flags)
    }
    /// Prepare the NFC chip. A first boot records initialization.
    fn start(&mut self, flags: u32) -> Result<(), Stop> {
        #[cfg(not(feature = "storage"))]
        let _ = flags;
        #[cfg(feature = "nfc")]
        {
            // SAFETY: Boot owns the NFC chip and its interrupt is disabled.
            unsafe { hal::ck_board_nfc_prepare() };
            if !P::NFC_EEPROM_PROVISIONED_BY_BOOTLOADER
            // SAFETY: The bus is prepared and no transport is polling the chip.
            && unsafe { transport::nfc::ck_nfc_configure() } != 0
            {
                return Err(BOOT_FAILURE);
            }
            #[cfg(feature = "usb-device")]
            if SETTINGS.load(Relaxed) & config::NFC == 0
            // SAFETY: Only a dual-interface board can silence its idle NFC front end.
            && unsafe { transport::nfc::ck_nfc_silence() } != 0
            {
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
    fn serve_nfc(self, mode_at_boot: bool) -> Stop {
        #[cfg(not(feature = "usb-device"))]
        let _ = mode_at_boot;
        // SAFETY: Initialize the selected transport before enabling its interrupt.
        unsafe {
            transport::nfc::init::<P>();
            ck_board_nfc_irq_enable();
            ck_board_stack_paint();
        }
        #[cfg_attr(test, allow(clippy::never_loop))]
        loop {
            // SAFETY: The serialized NFC foreground owns the installed Provider.
            unsafe { transport::nfc::poll::<P>() };
            // A dual-interface board resets when its USB supply returns.
            #[cfg(feature = "usb-device")]
            // SAFETY: Only boards with an independent mode pin resample it.
            if !mode_at_boot && unsafe { ck_board_mode_pin() } == 0 {
                return Stop::Reset;
            }
            // SAFETY: Stack painting has completed and the poll has returned.
            unsafe { ck_board_stack_report() };
            #[cfg(test)]
            return Stop::Iteration;
        }
    }
    #[cfg(feature = "usb-device")]
    fn serve_usb(self, mode_at_boot: bool) -> Stop {
        #[cfg(not(feature = "nfc"))]
        let _ = mode_at_boot;
        // SAFETY: Boot selected USB and no other transport owns the controller.
        unsafe { transport::usb::init() };
        // Enumeration and normal operation both handle a supply change before
        // servicing resets. Only full service acknowledges and rearms OUT.
        let service = || {
            #[cfg(feature = "nfc")]
            // Boards sharing the USB pin never sample it after startup.
            if !mode_at_boot && self.detect_nfc(false) {
                return Some(Stop::Reset);
            }
            // SAFETY: The foreground runs between Core calls with the installed Provider.
            unsafe { service_usb::<P>() };
            None
        };
        // SAFETY: USB initialization installed the readiness callback.
        while unsafe { ck_board_usb_ready() } == 0 {
            if let Some(stop) = service() {
                return stop;
            }
        }
        // SAFETY: The controller has completed startup on the enumeration clock.
        unsafe { ck_board_clock(CLOCK_USB_OPERATING) };
        for primitive in 0..CRYPTO_CHECK_COUNT {
            // SAFETY: The index is within the board ABI and no applet is active.
            if unsafe { ck_board_crypto_check(primitive) } != 0 {
                return FAST_BLINK;
            }
        }
        // SAFETY: Boot checks are complete and the foreground owns the board.
        unsafe {
            ck_device_led_idle();
            ck_board_stack_paint();
        }
        #[cfg_attr(test, allow(clippy::never_loop))]
        loop {
            if let Some(stop) = service() {
                return stop;
            }
            // SAFETY: Only the serialized USB foreground dispatches application
            // work. Each poll releases Core before the next one starts.
            unsafe {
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
            }
            #[cfg(test)]
            return Stop::Iteration;
        }
    }
}

#[cfg(feature = "platform-serial")]
///
/// # Safety
/// Use the installed Provider on the serialized device loop.
pub unsafe fn serial<P: Provider>() -> [u8; 4] {
    // Device callbacks may only read this independent raw config page. No
    // reentry into Core, LittleFS cache, crypto or the caller's workspace.
    P::with_platform(|p| config::serial(p.storage))
}
