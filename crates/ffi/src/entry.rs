// SPDX-License-Identifier: Apache-2.0
//! Outer backend selection for the serialized shared runtime.
//! Unsafe runtime entrypoints require one Provider for an installed runtime's
//! lifetime, including transport reset/cleanup: a lease must return to the
//! same staging backend that acquired it. IRQ callbacks never select a Provider.
use canokey_platform_api::{Backends, Platform};
pub mod engine;
#[cfg(feature = "ctap")]
pub mod hid_command {
    pub use crate::transport::hid::command::{poll, reset};
}
#[cfg(feature = "device-runtime")]
pub mod device {
    #[cfg(feature = "platform-serial")]
    pub use crate::runtime::device::serial;
    pub use crate::runtime::device::{
        ck_device_led_idle as led_idle, ck_device_settings as settings, main, progress,
    };
}
#[cfg(feature = "device-runtime")]
pub mod timer {
    pub use crate::runtime::timer::{ck_timer_irq as irq, ck_timer_set_timeout as set_timeout};
}
#[cfg(feature = "usb-keyboard")]
pub mod keyboard {
    pub use crate::transport::keyboard::poll_provider as poll;
}
#[cfg(feature = "nfc")]
pub mod nfc {
    #[cfg(feature = "nfc-presence")]
    pub use crate::transport::nfc::take_up;
    pub use crate::transport::nfc::{init, is_nfc as mode, nfc_handler as interrupt, poll};
}
#[cfg(feature = "usb-hid")]
pub mod hid {
    pub use crate::transport::hid::link::{ck_hid_active as active, ck_hid_busy as busy, poll};
    ///
    /// # Safety
    /// Call on the serialized main loop during an active HID execution.
    pub unsafe fn keepalive(waiting: bool) {
        // SAFETY: The caller is on the serialized main loop during an active HID execution.
        unsafe { crate::transport::hid::link::ck_hid_keepalive(u8::from(waiting)) }
    }
}
#[cfg(feature = "usb-ccid")]
pub mod ccid {
    pub use crate::transport::ccid::{ck_ccid_idle as idle, poll};
}
#[cfg(feature = "usb-webusb")]
pub mod webusb {
    pub use crate::transport::webusb::poll;
}
#[cfg(feature = "usb-device")]
pub mod usb {
    pub use crate::transport::usb::{
        ck_usb_bus_reset as bus_reset, ck_usb_configured as configured, ck_usb_in as in_event,
        ck_usb_out as out_event, ck_usb_resume as resume, ck_usb_set_landing as set_landing,
        ck_usb_setup as setup, ck_usb_suspend as suspend, deinit, init, progress,
    };

    /// # Safety
    /// Run only on the serialized main loop, outside any Core borrow, using
    /// the installed Provider. IRQs only publish the lifecycle flags consumed
    /// here. Enumeration must not dispatch application commands before boot
    /// self-checks; service reset/cleanup independently of normal transport poll.
    pub unsafe fn service<P: super::Provider>() {
        // SAFETY: The caller serializes lifecycle cleanup with Core and uses the Provider that owns the leases.
        unsafe {
            #[cfg(feature = "nfc")]
            if crate::transport::nfc::is_nfc() != 0 {
                return;
            }
            let generation = crate::transport::usb::service_generation();
            #[cfg(feature = "usb-webusb")]
            crate::transport::webusb::service_reset::<P>();
            #[cfg(feature = "usb-hid")]
            crate::transport::hid::link::service_reset::<P>();
            #[cfg(feature = "usb-ccid")]
            crate::transport::ccid::service_reset::<P>();
            crate::transport::usb::service_complete(generation);
        }
    }
}

/// Capabilities constructed by the firmware, host or test owner.
///
/// Construction must not borrow transport state across Core execution: device
/// progress may service disjoint IRQ mailboxes while these capabilities are live.
pub trait Provider {
    type Backends: Backends;
    #[cfg(feature = "ctap")]
    type Staging: Staging;
    /// Run one synchronous USB operation on the serialized foreground.
    /// Call the closure exactly once. Boards may indicate activity across
    /// its nested platform accesses without borrowing Core or the transport.
    fn with_usb_activity<T>(run: impl FnOnce() -> T) -> T {
        run()
    }
    /// The NFC main loop holds the I/O lock and has no RX, TX or timer work.
    /// A board may lower its clock here if its NFC IRQ restores it before chip I/O.
    #[cfg(feature = "nfc")]
    fn nfc_idle() {}
    /// Foreground notification after the last response frame or link loss.
    #[cfg(feature = "nfc")]
    fn nfc_response_complete() {}
    fn with_platform<T>(run: impl FnOnce(&mut Platform<'_, Self::Backends>) -> T) -> T;
}

/// Firmware main-loop capabilities; presence sampling must never enter Core.
#[cfg(feature = "device-runtime")]
pub trait FirmwareProvider: Provider {
    /// Sample the mode pin once and keep the selected transport until reset.
    const NFC_MODE_AT_BOOT: bool = false;

    /// The bootloader provisions the NFC EEPROM before application installation.
    const NFC_EEPROM_PROVISIONED_BY_BOOTLOADER: bool = false;

    ///
    /// # Safety
    /// Call before application service starts and with exclusive access to the installed storage.
    /// Return Missing only for an unformatted volume, never on an I/O error.
    unsafe fn storage_mount() -> Result<(), canokey_platform_api::StorageError>;
    ///
    /// # Safety
    /// Call with exclusive access to the installed storage and no live record handles.
    unsafe fn storage_format() -> Result<(), canokey_platform_api::StorageError>;
    #[cfg(feature = "ctap")]
    ///
    /// # Safety
    /// Call from the serialized main loop. The hardware sampler must not enter Core.
    unsafe fn sample_presence();
}

/// Serialized CTAP request staging for HID and NFC. Callers must clear the
/// lease before releasing it. No backend may expose a hardware slice or
/// release another owner's lease.
#[cfg(feature = "ctap")]
pub trait Staging {
    fn capacity() -> usize;
    fn acquire(owner: u8) -> bool;
    fn clear() -> bool;
    fn release(owner: u8) -> bool;
    fn read(offset: usize, out: &mut [u8]) -> bool;
    fn write(offset: usize, bytes: &[u8]) -> bool;
}
