// SPDX-License-Identifier: Apache-2.0
//! C platform adapters split by capability. The safe core sees only the typed platform API.

#[cfg(all(feature = "static-backend", not(feature = "dynamic-backend")))]
use canokey_platform_api::BackendTypes;
mod device;
mod storage;
use canokey_core::platform_api::Platform;
use canokey_crypto_backend::CryptoBackend;
use canokey_platform_api::MemoryBackend;
use device::{DeviceBackend, DeviceRuntime};
use storage::StorageBackend;

#[cfg(all(feature = "static-backend", not(feature = "dynamic-backend")))]
pub(crate) type BoundPlatform<'a> = Platform<
    'a,
    BackendTypes<StorageBackend, CryptoBackend, DeviceBackend<Runtime>, MemoryBackend>,
>;
#[cfg(not(all(feature = "static-backend", not(feature = "dynamic-backend"))))]
pub(crate) type BoundPlatform<'a> = Platform<'a, canokey_platform_api::DynamicBackends<'static>>;

pub struct CallbackProvider;
#[cfg(all(feature = "ctap", feature = "callback-provider"))]
impl CallbackProvider {
    /// # Safety
    /// Sample only on the serialized main loop, outside active Core calls.
    pub unsafe fn sample_presence() {
        // SAFETY: The device adapter is used by the serialized board loop with its callbacks installed.
        unsafe { device::presence_sample::<Runtime>() }
    }
}
impl crate::entry::Provider for CallbackProvider {
    #[cfg(feature = "ctap")]
    type Staging = Scratch;
    #[cfg(all(feature = "static-backend", not(feature = "dynamic-backend")))]
    type Backends =
        BackendTypes<StorageBackend, CryptoBackend, DeviceBackend<Runtime>, MemoryBackend>;
    #[cfg(not(all(feature = "static-backend", not(feature = "dynamic-backend"))))]
    type Backends = canokey_platform_api::DynamicBackends<'static>;
    fn with_platform<T>(run: impl FnOnce(&mut BoundPlatform<'_>) -> T) -> T {
        with_platform(run)
    }
}

#[cfg(feature = "ctap")]
pub struct Scratch;
#[cfg(feature = "ctap")]
impl crate::entry::Staging for Scratch {
    fn capacity() -> usize {
        // SAFETY: The serialized staging owner calls its matching native scratch backend.
        unsafe { crate::sys::pke_buffer_size() }
    }
    fn acquire(owner: u8) -> bool {
        // SAFETY: The serialized staging owner calls its matching native scratch backend.
        unsafe { crate::sys::pke_buffer_acquire(owner) == 0 }
    }
    fn clear() -> bool {
        // SAFETY: The serialized staging owner calls its matching native scratch backend.
        unsafe { crate::sys::pke_buffer_clear() == 0 }
    }
    fn release(owner: u8) -> bool {
        // SAFETY: The serialized staging owner calls its matching native scratch backend.
        unsafe { crate::sys::pke_buffer_release(owner) == 0 }
    }
    fn read(offset: usize, out: &mut [u8]) -> bool {
        // SAFETY: The serialized staging owner supplies a live slice for the pointer and byte count.
        unsafe { crate::sys::pke_buffer_read(offset, out.as_mut_ptr(), out.len()) == 0 }
    }
    fn write(offset: usize, bytes: &[u8]) -> bool {
        // SAFETY: The serialized staging owner supplies a live slice for the pointer and byte count.
        unsafe { crate::sys::pke_buffer_write(offset, bytes.as_ptr(), bytes.len()) == 0 }
    }
}

pub struct Runtime;
impl DeviceRuntime for Runtime {
    #[cfg(feature = "device-runtime")]
    fn settings(flags: u32) {
        // SAFETY: The device adapter is used by the serialized board loop with its callbacks installed.
        unsafe { crate::runtime::device::ck_device_settings(flags) };
    }
    #[cfg(all(feature = "device-runtime", feature = "platform-device"))]
    fn led_idle() {
        // SAFETY: The device adapter is used by the serialized board loop with its callbacks installed.
        unsafe { crate::runtime::device::ck_device_led_idle() };
    }
    #[cfg(all(feature = "device-runtime", feature = "platform-device"))]
    fn progress() -> bool {
        // SAFETY: The device adapter is used by the serialized board loop with its callbacks installed.
        unsafe { crate::runtime::device::progress::<CallbackProvider>() != 0 }
    }
    #[cfg(all(feature = "device-runtime", feature = "platform-serial"))]
    fn serial(out: &mut [u8; 4]) {
        // SAFETY: The synchronous native callback receives the live slice pointer and its matching length.
        unsafe { crate::runtime::device::serial::<CallbackProvider>(out.as_mut_ptr()) };
    }
    #[cfg(feature = "ctap")]
    fn keepalive(waiting: bool) {
        #[cfg(feature = "usb-hid")]
        // SAFETY: The device adapter is used by the serialized board loop with its callbacks installed.
        unsafe {
            crate::transport::hid::link::ck_hid_keepalive(u8::from(waiting))
        };
        #[cfg(not(feature = "usb-hid"))]
        let _ = waiting;
    }
}

#[cfg(all(feature = "device-runtime", feature = "storage"))]
fn storage_status(
    value: i32,
    failure: canokey_platform_api::StorageError,
) -> Result<(), canokey_platform_api::StorageError> {
    if value == 0 { Ok(()) } else { Err(failure) }
}

#[cfg(feature = "device-runtime")]
impl crate::entry::FirmwareProvider for CallbackProvider {
    // The NFC-only runtime fixture models a card installed through its loader.
    #[cfg(all(test, feature = "nfc", not(feature = "usb-device")))]
    const NFC_EEPROM_PROVISIONED_BY_BOOTLOADER: bool = true;

    unsafe fn storage_mount() -> Result<(), canokey_platform_api::StorageError> {
        #[cfg(all(feature = "storage", not(test)))]
        // SAFETY: The device adapter is used by the serialized board loop with its callbacks installed.
        unsafe {
            return storage_status(
                crate::sys::ck_storage_init(),
                canokey_platform_api::StorageError::Unavailable,
            );
        }
        #[cfg(all(feature = "storage", test))]
        // SAFETY: The device adapter is used by the serialized board loop with its callbacks installed.
        unsafe {
            return storage_status(
                crate::runtime::device::tests::hal::ck_storage_init(),
                canokey_platform_api::StorageError::Unavailable,
            );
        }
        #[cfg(not(feature = "storage"))]
        {
            Ok(())
        }
    }
    unsafe fn storage_format() -> Result<(), canokey_platform_api::StorageError> {
        #[cfg(all(feature = "storage", not(test)))]
        // SAFETY: The device adapter is used by the serialized board loop with its callbacks installed.
        unsafe {
            return storage_status(
                crate::sys::ck_storage_format(),
                canokey_platform_api::StorageError::Uncertain,
            );
        }
        #[cfg(all(feature = "storage", test))]
        // SAFETY: The device adapter is used by the serialized board loop with its callbacks installed.
        unsafe {
            return storage_status(
                crate::runtime::device::tests::hal::ck_storage_format(),
                canokey_platform_api::StorageError::Uncertain,
            );
        }
        #[cfg(not(feature = "storage"))]
        {
            Ok(())
        }
    }
    #[cfg(feature = "ctap")]
    unsafe fn sample_presence() {
        #[cfg(not(test))]
        // SAFETY: The device adapter is used by the serialized board loop with its callbacks installed.
        unsafe {
            device::presence_sample::<Runtime>()
        };
        #[cfg(test)]
        // SAFETY: The device adapter is used by the serialized board loop with its callbacks installed.
        unsafe {
            crate::runtime::device::tests::ck_core_presence_sample()
        };
    }
}

pub(crate) fn with_platform<T>(run: impl FnOnce(&mut BoundPlatform<'_>) -> T) -> T {
    // SAFETY: callers are the serialized C entrypoints or their main-loop
    // continuation. The closure cannot let any of these borrows escape.
    let (mut storage, mut crypto, mut device) = unsafe {
        (
            StorageBackend::new(),
            CryptoBackend::new(),
            DeviceBackend::<Runtime>::new(),
        )
    };
    run(&mut Platform::new(
        &mut storage,
        &mut crypto,
        &mut device,
        &MemoryBackend,
    ))
}
