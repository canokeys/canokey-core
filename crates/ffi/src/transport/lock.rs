// SPDX-License-Identifier: Apache-2.0
use core::{cell::Cell, marker::PhantomData};

mod sealed {
    // Keep each volatile snapshot a single, naturally aligned target-width load.
    pub trait Scalar: Copy + Send {}
    impl Scalar for bool {}
    impl Scalar for u8 {}
    impl Scalar for u16 {}
    impl Scalar for u32 {}
}

/// Evidence that the current serialized controller context masks USB interrupts.
/// The mask can nest, so it does not imply an exclusive borrow of any state.
pub(crate) struct UsbMask(PhantomData<*mut ()>);

/// # Safety
/// Run on the single controller context shared by the main loop and USB IRQ.
/// Host fixtures must serialize all access, including unmasked snapshots.
/// Keep the board mask in force until the closure returns.
#[inline]
pub(crate) unsafe fn with_usb_mask<T>(run: impl FnOnce(&UsbMask) -> T) -> T {
    usb_locked(|| run(&UsbMask(PhantomData)))
}

/// IRQ-published scalar. Masked accesses copy values and never loan storage.
#[repr(transparent)]
pub(crate) struct IrqScalar<T: sealed::Scalar>(Cell<T>);

// SAFETY: Safe accesses require a mask obtainable only on the serialized USB
// context. It cannot escape the closure or cross threads. Nested masks only
// copy primitive values through Cell. Unmasked reads are separately unsafe.
unsafe impl<T: sealed::Scalar> Sync for IrqScalar<T> {}

impl<T: sealed::Scalar> IrqScalar<T> {
    pub(crate) const fn new(value: T) -> Self {
        Self(Cell::new(value))
    }

    #[inline]
    pub(crate) fn get(&self, _mask: &UsbMask) -> T {
        self.0.get()
    }

    #[inline]
    pub(crate) fn set(&self, _mask: &UsbMask, value: T) {
        self.0.set(value);
    }

    /// # Safety
    /// Only sample on the serialized controller context, where a single
    /// aligned load cannot overlap a write. Volatile does not synchronize
    /// threads or grant a lease on the corresponding mailbox.
    #[inline]
    pub(crate) unsafe fn snapshot(&self) -> T {
        // SAFETY: The caller excludes overlapping writes and Cell supplies
        // a live, naturally aligned pointer to an initialized scalar.
        unsafe { self.0.as_ptr().read_volatile() }
    }
}

pub(crate) fn usb_locked<T>(run: impl FnOnce() -> T) -> T {
    #[cfg(not(all(
        test,
        any(feature = "usb-ccid", feature = "usb-hid"),
        not(feature = "usb-device")
    )))]
    use crate::sys::{ck_usb_dcd_lock, ck_usb_dcd_unlock};
    #[cfg(all(
        test,
        feature = "usb-ccid",
        not(feature = "usb-device"),
        not(feature = "usb-hid")
    ))]
    use crate::transport::ccid::io::tests::{ck_usb_dcd_lock, ck_usb_dcd_unlock};
    #[cfg(all(test, feature = "usb-hid", not(feature = "usb-device")))]
    use crate::transport::hid::link::tests::{ck_usb_dcd_lock, ck_usb_dcd_unlock};
    // SAFETY: The board lock masks USB interrupts and restores the returned mask after the closure.
    let mask = unsafe { ck_usb_dcd_lock() };
    let result = run();
    // SAFETY: Restore exactly the mask obtained for this invocation.
    unsafe { ck_usb_dcd_unlock(mask) };
    result
}

#[cfg(all(test, feature = "usb-device"))]
#[test]
fn nested_mask_preserves_scalar_updates() {
    let _guard = crate::TRANSPORT_TEST_LOCK.lock().unwrap();
    let epoch = IrqScalar::new(u32::MAX);
    // SAFETY: The fixture serializes the controller and all accesses to epoch.
    unsafe {
        with_usb_mask(|outer| {
            with_usb_mask(|inner| epoch.set(inner, epoch.get(inner).wrapping_add(1)));
            assert_eq!(epoch.get(outer), 0);
            epoch.set(outer, 1);
        });
        assert_eq!(epoch.snapshot(), 1);
    }
}
