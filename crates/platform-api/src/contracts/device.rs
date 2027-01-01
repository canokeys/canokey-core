// SPDX-License-Identifier: Apache-2.0
// CIU board ABI writes the complete 13-byte chip identifier.
pub const CHIP_ID_BYTES: usize = 13;
/// CTAP §5 maximum lifetime of UP established by NFC power-on.
pub const NFC_UP_LIMIT_MS: u32 = 120_000;
/// CTAP owner in the PKE staging ABI. Transport sessions use separate IDs.
pub const PKE_LEASE_CTAP: u8 = 0x80;
/// Bytes exposed by CIU's PKE buffer API. The target checks its native key
/// layout against this value independently of the logical CTAP request limit.
pub const CIU_PKE_STAGING_BYTES: usize = 1296;
/// Stable kinds passed to the board-information C ABI and ADMIN read command.
pub mod board_info_kind {
    pub const FIRMWARE: u8 = 0x00;
    pub const PRODUCT: u8 = 0x01;
    pub const CORE: u8 = 0x02;
    pub const CHIP_ID: u8 = 0x03;
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootError {
    Absent,
    Locked,
    Write,
}

pub trait Device {
    /// Only a transient application may commit a return to download mode.
    /// On success the caller may clear configuration before replying. Reset
    /// after the final response or link loss, even if that later clear fails.
    fn return_to_bootloader(&mut self) -> Result<(), BootError> {
        Err(BootError::Absent)
    }
    /// Write the device serial. Native bindings without `platform-serial` leave
    /// output unchanged; callers must initialize any fallback before the call.
    fn serial(&mut self, output: &mut [u8; 4]);
    /// Raw firmware version (0), product (1), core revision (2), or chip ID (3).
    /// The caller owns protocol validation and response truncation.
    fn information(&mut self, kind: u8, output: &mut [u8]) -> usize {
        let data: &[u8] = if kind == board_info_kind::CHIP_ID {
            &[0; CHIP_ID_BYTES]
        } else {
            b"unknown"
        };
        let len = output.len().min(data.len());
        output[..len].copy_from_slice(&data[..len]);
        len
    }
    /// Hardware bootloader handoff word, if this board supports recovery.
    fn recovery_word(&mut self) -> Option<u32> {
        None
    }
    fn now(&mut self) -> u32;
    /// Milliseconds since power-on, saturating at u32::MAX. Unlike now(),
    /// this must never wrap or restart on session or transport reset.
    /// Without a boot clock, CTAP reset and time-limited NFC taps fail closed.
    fn uptime_ms(&mut self) -> u32 {
        u32::MAX
    }
    fn touched(&mut self) -> bool;
    /// Whether the device is operating in contactless mode.
    fn contactless(&mut self) -> bool {
        false
    }
    /// Consume an unexpired NFC user-presence grant.
    fn take_nfc_up(&mut self) -> bool {
        false
    }
    /// Publish settings to disjoint device/IRQ state; must not reenter Core.
    fn configuration_changed(&mut self, _flags: u32) {}
    fn led_idle(&mut self) {
        self.led(false);
    }
    fn wink(&mut self) {}
    /// Transport-only progress; false means reset/disconnect/cancel.
    fn progress(&mut self) -> bool;
    /// Transport-only status: true while waiting for user presence, false while processing.
    fn keepalive(&mut self, _waiting: bool) {}
    fn led(&mut self, on: bool);
}

#[cfg(feature = "ctap")]
const WINK_MS: u32 = 1_000;
#[cfg(feature = "ctap")]
const WINK_INTERVAL_MS: u32 = 50;

#[cfg(feature = "ctap")]
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering::Relaxed};

/// LED timing for CTAPHID WINK. The serialized foreground calls start,
/// sample and clear. Relaxed scalar access avoids borrowing mutable globals.
/// The two fields do not publish any other data or synchronize callbacks.
#[cfg(feature = "ctap")]
pub struct Wink {
    started: AtomicU32,
    active: AtomicBool,
}

#[cfg(feature = "ctap")]
impl Wink {
    pub const fn new() -> Self {
        Self {
            started: AtomicU32::new(0),
            active: AtomicBool::new(false),
        }
    }

    pub fn sample(&self, now: u32) -> Option<bool> {
        if !self.active() {
            return None;
        }
        let elapsed = now.wrapping_sub(self.started.load(Relaxed));
        if elapsed >= WINK_MS {
            self.clear();
            return Some(false);
        }
        Some((elapsed / WINK_INTERVAL_MS).is_multiple_of(2))
    }

    pub fn active(&self) -> bool {
        self.active.load(Relaxed)
    }

    pub fn start(&self, now: u32) {
        self.started.store(now, Relaxed);
        self.active.store(true, Relaxed);
    }

    pub fn clear(&self) {
        self.active.store(false, Relaxed);
    }
}
