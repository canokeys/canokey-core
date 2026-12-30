// SPDX-License-Identifier: Apache-2.0
//! Direct Rust capability fakes for tests of the shared transport composition.
use crate::storage::Records;
use canokey_ffi::entry::{Provider, Staging};
use canokey_platform_api::{BackendTypes, CIU_PKE_STAGING_BYTES, Device, MemoryBackend, Platform};
use std::cell::{Cell, RefCell};
thread_local! {
    static RECORDS: RefCell<Records> = RefCell::new(Records::new());
    static NOW: Cell<fn() -> u64> = Cell::new(|| 0);
    static PROGRESS: Cell<fn() -> bool> = Cell::new(|| false);
    static TOUCH: Cell<fn() -> bool> = Cell::new(|| false);
    static PRESENCE: RefCell<canokey_platform_api::Wink> = const { RefCell::new(canokey_platform_api::Wink::new()) };
    static SCRATCH: RefCell<Scratch> = const { RefCell::new(Scratch {
        bytes: [0; CIU_PKE_STAGING_BYTES], owner: 0, cleared: false,
        attempts: 0, leases: 0, clears: 0,
    }) };
}
pub fn records<T>(run: impl FnOnce(&mut Records) -> T) -> T {
    RECORDS.with(|records| run(&mut records.borrow_mut()))
}
pub fn device_hooks(now: fn() -> u64, progress: fn() -> bool) {
    NOW.set(now);
    PROGRESS.set(progress);
}
pub fn touch_hook(touched: fn() -> bool) {
    TOUCH.set(touched);
}
/// Advance the main-loop WINK indication outside Core.
pub fn presence_sample() {
    if !Clock.contactless() {
        PRESENCE.with(|poll| poll.borrow_mut().sample(Clock.now()));
    }
}
pub struct Clock;
impl Device for Clock {
    fn serial(&mut self, out: &mut [u8; 4]) {
        out.fill(0);
    }
    fn now(&mut self) -> u32 {
        NOW.with(|f| f.get()() as u32)
    }
    fn uptime_ms(&mut self) -> u32 {
        NOW.with(|f| f.get()().try_into().unwrap_or(u32::MAX))
    }
    fn touched(&mut self) -> bool {
        PRESENCE.with(|poll| poll.borrow_mut().clear());
        TOUCH.with(|f| f.get()())
    }
    fn wink(&mut self) {
        PRESENCE.with(|poll| poll.borrow_mut().start(self.now()));
    }
    fn contactless(&mut self) -> bool {
        #[cfg(feature = "transport-nfc")]
        {
            // Observe the facade's actual RF mode, as the product Device does.
            unsafe { canokey_ffi::entry::nfc::mode() != 0 }
        }
        #[cfg(not(feature = "transport-nfc"))]
        false
    }
    #[cfg(all(feature = "transport-nfc", feature = "ctap"))]
    fn take_nfc_up(&mut self) -> bool {
        // SAFETY: The card executable services the NFC facade on one thread.
        unsafe { canokey_ffi::entry::nfc::take_up() }
    }
    fn progress(&mut self) -> bool {
        PROGRESS.with(|f| f.get()())
    }
    fn keepalive(&mut self, waiting: bool) {
        unsafe { canokey_ffi::entry::hid::keepalive(waiting) }
    }
    fn led(&mut self, _: bool) {}
}
pub struct Fake;
impl Provider for Fake {
    type Backends =
        BackendTypes<Records, canokey_crypto_backend::CryptoBackend, Clock, MemoryBackend>;
    type Staging = Scratch;
    fn with_platform<T>(run: impl FnOnce(&mut Platform<'_, Self::Backends>) -> T) -> T {
        records(|storage| {
            let mut crypto = unsafe { canokey_crypto_backend::CryptoBackend::new() };
            run(&mut Platform::new(
                storage,
                &mut crypto,
                &mut Clock,
                &MemoryBackend,
            ))
        })
    }
}
pub struct Scratch {
    bytes: [u8; CIU_PKE_STAGING_BYTES],
    // Zero input still requires an explicit clear after the last write.
    cleared: bool,
    pub owner: u8,
    // A second transport can request the same owner without opening a new lease.
    pub attempts: usize,
    pub leases: usize,
    pub clears: usize,
}
pub fn scratch<T>(run: impl FnOnce(&Scratch) -> T) -> T {
    SCRATCH.with(|scratch| run(&scratch.borrow()))
}
/// Normal transport flows acquire once per request that needs staging.
pub fn clean_scratch() {
    scratch(|s| {
        assert_eq!(s.owner, 0);
        assert_eq!(
            s.attempts, s.leases,
            "unexpected staging contention or reacquisition"
        );
        assert_eq!(s.leases, s.clears);
    });
}
impl Staging for Scratch {
    fn capacity() -> usize {
        scratch(|s| s.bytes.len())
    }
    fn acquire(owner: u8) -> bool {
        SCRATCH.with(|scratch| {
            let mut scratch = scratch.borrow_mut();
            scratch.attempts += 1;
            if owner == 0 {
                return false;
            }
            // CIU has one owner and no reference count.
            if scratch.owner != 0 {
                return scratch.owner == owner;
            }
            scratch.owner = owner;
            scratch.cleared = false;
            scratch.leases += 1;
            true
        })
    }
    fn clear() -> bool {
        SCRATCH.with(|scratch| {
            let mut scratch = scratch.borrow_mut();
            if scratch.owner == 0 {
                return false;
            }
            scratch.bytes.fill(0);
            scratch.cleared = true;
            scratch.clears += 1;
            true
        })
    }
    fn release(owner: u8) -> bool {
        SCRATCH.with(|scratch| {
            let mut scratch = scratch.borrow_mut();
            if owner == 0 || scratch.owner != owner || !scratch.cleared {
                return false;
            }
            assert!(scratch.bytes.iter().all(|b| *b == 0));
            scratch.owner = 0;
            true
        })
    }
    fn read(offset: usize, out: &mut [u8]) -> bool {
        SCRATCH.with(|scratch| {
            let scratch = scratch.borrow();
            if scratch.owner == 0 {
                return false;
            }
            let Some(bytes) = offset
                .checked_add(out.len())
                .and_then(|end| scratch.bytes.get(offset..end))
            else {
                return false;
            };
            out.copy_from_slice(bytes);
            true
        })
    }
    fn write(offset: usize, input: &[u8]) -> bool {
        SCRATCH.with(|scratch| {
            let mut scratch = scratch.borrow_mut();
            if scratch.owner == 0 {
                return false;
            }
            let Some(bytes) = offset
                .checked_add(input.len())
                .and_then(|end| scratch.bytes.get_mut(offset..end))
            else {
                return false;
            };
            bytes.copy_from_slice(input);
            scratch.cleared = false;
            true
        })
    }
}
