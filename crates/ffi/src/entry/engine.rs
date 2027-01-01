// SPDX-License-Identifier: Apache-2.0
//! Serialized shared Core operations with outer-selected capabilities. RX/TX may alias.
use super::Provider;
use canokey_core::Core;
#[cfg(feature = "pass")]
use canokey_platform_api::Memory;
// Safety contract: the C main loop serializes every entrypoint. USB/timer
// interrupts may maintain transport state but must never borrow CORE.
// Storage lives in BSS; construct state on first main-loop access instead of
// storing a mostly-zero Core initialization image in Flash.
crate::lazy_state!(
    CORE,
    CORE_READY,
    Core,
    Core::new(),
    initialize_core,
    borrow_core
);
/// Serialized main-loop query. Never call from an IRQ or a progress callback
/// while Core is executing; it would overlap the active mutable borrow.
#[cfg(feature = "usb-ccid")]
///
/// # Safety
/// Use the serialized main loop outside any Core operation or progress callback.
pub unsafe fn can_preempt() -> bool {
    // SAFETY: The serialized main loop owns Core, and this call uses the installed Provider.
    unsafe { borrow_core(|core| core.can_preempt()) }
}
///
/// # Safety
/// Use the installed Provider on the serialized main loop, outside any existing Core borrow.
pub unsafe fn install<P: Provider>() -> i32 {
    // SAFETY: The serialized main loop owns Core, and this call uses the installed Provider.
    unsafe { with_core::<P, _>(|core, p| core.install(p).map_or(-1, |_| 0)) }
}
///
/// # Safety
/// Use the installed Provider on the serialized main loop, outside any existing Core borrow.
pub unsafe fn reset<P: Provider>() {
    // SAFETY: The serialized main loop owns Core, and this call uses the installed Provider.
    unsafe { with_core::<P, _>(|core, p| core.reset(p)) }
}
/// Reader logical power only; USB/device reset must use ck_core_reset.
///
/// # Safety
/// Use the installed Provider on the serialized main loop, outside any existing Core borrow.
pub unsafe fn slot_power<P: Provider>() {
    // SAFETY: The serialized main loop owns Core, and this call uses the installed Provider.
    unsafe { with_core::<P, _>(|core, p| core.slot_power(p)) }
}
pub fn applet_count() -> u8 {
    Core::applet_count()
}
///
/// # Safety
/// Use the installed Provider on the serialized main loop, outside any existing Core borrow.
/// Input must be readable for `len` bytes. Output must be initialized and
/// exclusively writable for `capacity` bytes. Each region lies in one allocation
/// outside Core and provider state. Input and output may overlap.
pub unsafe fn exchange<P: Provider>(
    owner: u8,
    input: *const u8,
    len: usize,
    out: *mut u8,
    capacity: usize,
) -> i32 {
    if input.is_null()
        || out.is_null()
        || len > isize::MAX as usize
        || capacity > isize::MAX as usize
        || capacity < canokey_protocol::apdu::STATUS_BYTES
    {
        return -1;
    }
    // SAFETY: The caller supplies both live regions; RX ends before the possibly overlapping TX borrow.
    unsafe {
        with_core::<P, _>(|core, p| {
            // End the immutable RX borrow before creating mutable TX: C permits
            // the input/output buffers to overlap, Rust references do not.
            let reply = core.receive(owner, core::slice::from_raw_parts(input, len), p);
            core.transmit(reply, core::slice::from_raw_parts_mut(out, capacity), p)
                .map_or(-1, |n| i32::try_from(n).unwrap())
        })
    }
}
#[cfg(feature = "pass")]
///
/// # Safety
/// Use the installed Provider on the serialized main loop, outside any existing Core borrow.
/// Output must be initialized and exclusively writable for `capacity` bytes
/// in one allocation outside Core and provider state.
pub unsafe fn touch<P: Provider>(index: u8, out: *mut u8, capacity: usize) -> i32 {
    if out.is_null() || capacity > isize::MAX as usize {
        return -1;
    }
    // SAFETY: The caller guarantees the validated buffer extents and exclusive access to Core.
    unsafe {
        with_core::<P, _>(|core, p| {
            core.touch(index, core::slice::from_raw_parts_mut(out, capacity), p)
                .map_or(-1, |n| i32::try_from(n).unwrap())
        })
    }
}
#[cfg(feature = "pass")]
///
/// # Safety
/// Use the installed Provider on the serialized main loop, outside any existing Core borrow.
/// The input must be readable for `len` bytes and the output writable for 20 bytes.
pub unsafe fn challenge<P: Provider>(index: u8, input: *const u8, len: usize, out: *mut u8) -> i32 {
    const MAX_CHALLENGE_BYTES: usize = 64;
    const CHALLENGE_OUTPUT_BYTES: usize = 20;
    // The C ABI fixes the output buffer at CHALLENGE_OUTPUT_BYTES.
    if input.is_null() || out.is_null() || len > MAX_CHALLENGE_BYTES {
        return -1;
    }
    // SAFETY: The caller guarantees the validated buffer extents and exclusive access to Core.
    unsafe {
        with_core::<P, _>(|core, p| {
            let mut result = [0; CHALLENGE_OUTPUT_BYTES];
            let status = core.challenge(
                index,
                core::slice::from_raw_parts(input, len),
                &mut result,
                p,
            );
            if status.is_ok() {
                core::ptr::copy_nonoverlapping(result.as_ptr(), out, CHALLENGE_OUTPUT_BYTES);
            }
            p.memory.wipe(&mut result);
            status.map_or(-1, |_| 0)
        })
    }
}

#[cfg(feature = "pass")]
///
/// # Safety
/// Use the installed Provider on the serialized main loop, outside any existing Core borrow.
pub unsafe fn output_cancel<P: Provider>(pressed: bool) {
    // SAFETY: The serialized main loop owns Core, and this call uses the installed Provider.
    unsafe { with_core::<P, _>(|core, p| core.cancel_output(pressed, p)) }
}

#[cfg(feature = "pass")]
///
/// # Safety
/// Use the installed Provider on the serialized main loop, outside any existing Core borrow.
pub unsafe fn output_sample<P: Provider>(pressed: bool, now: u32, ready: bool) -> Option<u8> {
    // SAFETY: The serialized main loop owns Core, and this call uses the installed Provider.
    unsafe { with_core::<P, _>(|core, p| core.sample_output(pressed, now, ready, p)) }
}

// Main-loop only, after keyboard session arbitration. Config reads do not
// retain the shared APDU or crypto workspace.
#[cfg(feature = "pass")]
pub fn keyboard_usage<P: Provider>(ch: u8) -> Option<(u8, u8)> {
    P::with_platform(|p| canokey_core::runtime::config::keyboard_usage(p.storage, ch))
}

/// A single, non-transferable main-loop turn. Each operation reborrows
/// the turn exclusively, so a callback cannot use it to reenter Core.
#[cfg(any(
    feature = "ctap",
    feature = "usb-ccid",
    all(feature = "nfc", not(test))
))]
pub(crate) struct Foreground<'turn, P>(core::marker::PhantomData<&'turn mut *mut P>);

#[cfg(any(
    feature = "ctap",
    feature = "usb-ccid",
    all(feature = "nfc", not(test))
))]
impl<P: Provider> Foreground<'_, P> {
    /// # Safety
    /// Only enter from the serialized foreground outside Core, with the
    /// installed Provider. No other turn may be live. Interrupts and nested
    /// progress must never enter or access Core while borrowed.
    #[inline]
    pub(crate) unsafe fn enter<R>(run: impl for<'a> FnOnce(Foreground<'a, P>) -> R) -> R {
        run(Foreground(core::marker::PhantomData))
    }

    #[inline]
    pub(crate) fn with_core<R>(
        &mut self,
        run: impl FnOnce(&mut Core, &mut canokey_platform_api::Platform<'_, P::Backends>) -> R,
    ) -> R {
        // SAFETY: enter scopes the only turn to this caller. The exclusive
        // reborrow spans run, and neither reference can escape in R.
        unsafe { with_core::<P, _>(run) }
    }

    /// CCID and NFC continuations own disjoint buffers. Only the public
    /// pointer entrypoint needs to support overlapping input and output.
    #[cfg(any(feature = "usb-ccid", all(feature = "nfc", not(test))))]
    // Share code on dual-interface devices. Single-interface builds can
    // inline the only call and avoid an extra frame on the APDU stack.
    #[cfg_attr(all(feature = "usb-ccid", feature = "nfc"), inline(never))]
    pub(crate) fn exchange(
        &mut self,
        owner: u8,
        input: &[u8],
        out: &mut [u8],
    ) -> Result<usize, ()> {
        if out.len() < canokey_protocol::apdu::STATUS_BYTES {
            return Err(());
        }
        self.with_core(|core, p| {
            let reply = core.receive(owner, input, p);
            core.transmit(reply, out, p).map_err(|_| ())
        })
    }
}

/// Borrow the shared APDU/HID Core with the installed runtime's capabilities.
///
/// # Safety
/// All Core access must be serialized by the outer runtime owner with the same
/// Provider for the runtime's lifetime. The callback, including its device/progress
/// callbacks, must not reenter Core or retain a Core/platform borrow.
///
/// Safe callers cannot enter the global mutable runtime:
/// ```compile_fail,E0133
/// use canokey_ffi::entry::{Provider, engine::with_core};
/// fn unguarded<P: Provider>() {
///     with_core::<P, _>(|_, _| ());
/// }
/// ```
/// The callback cannot return the singleton borrow:
/// ```compile_fail
/// use canokey_ffi::entry::{Provider, engine::with_core};
/// unsafe fn leak<P: Provider>() -> &'static mut canokey_core::Core {
///     unsafe { with_core::<P, _>(|core, _| core) }
/// }
/// ```
#[inline]
pub unsafe fn with_core<P: Provider, T>(
    run: impl FnOnce(&mut Core, &mut canokey_platform_api::Platform<'_, P::Backends>) -> T,
) -> T {
    // SAFETY: The serialized main loop owns Core, and this call uses the installed Provider.
    P::with_platform(|p| unsafe { borrow_core(|core| run(core, p)) })
}

#[cfg(all(feature = "device-runtime", not(test)))]
pub fn boot_flags<P: Provider>() -> Result<u32, canokey_platform_api::StorageError> {
    P::with_platform(|p| canokey_core::runtime::config::flags(p.storage))
}
#[cfg(all(feature = "device-runtime", feature = "storage", not(test)))]
pub fn pending_reset<P: Provider>() -> Result<bool, canokey_platform_api::StorageError> {
    #[cfg(feature = "admin")]
    return P::with_platform(|p| {
        canokey_core::runtime::config::pending_reset(p.storage).map(|r| r.is_some())
    });
    #[cfg(not(feature = "admin"))]
    Ok(false)
}
#[cfg(all(feature = "device-runtime", feature = "storage", not(test)))]
pub fn mark_initialized<P: Provider>() -> Result<(), canokey_platform_api::StorageError> {
    use canokey_core::runtime::config;
    P::with_platform(|p| config::update(p.storage, config::INITIALIZED, config::INITIALIZED))
}
