// SPDX-License-Identifier: Apache-2.0
//! Serialized test composition shared by APDU fixtures, replay and fuzzing.
use canokey_core::Core;
use canokey_platform_api::{Device, MemoryBackend, Platform};
pub mod storage;
#[cfg(feature = "transport-hid")]
pub mod transport;
pub const CCID_OWNER: u8 = 1;
pub const APDU_BYTES: usize = 512;

pub fn decode_hex(text: &str, limit: usize) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2) && text.len() / 2 <= limit);
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

pub fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(text, "{byte:02x}").unwrap();
    }
    text
}

pub struct Clock {
    ticks: u64,
    #[cfg(feature = "ctap")]
    polling: canokey_platform_api::Wink,
}
impl Clock {
    fn pressed(&self) -> bool {
        (20..60).contains(&(self.ticks % 100))
    }
    #[cfg(feature = "ctap")]
    pub fn sample(&mut self) {
        self.polling.sample(self.ticks as u32);
    }
}
impl Device for Clock {
    fn information(&mut self, kind: u8, output: &mut [u8]) -> usize {
        use canokey_platform_api::board_info_kind;
        let bytes: &[u8] = match kind {
            board_info_kind::FIRMWARE => b"0.0.0",
            board_info_kind::PRODUCT => b"CanoKey Rust Virtual Card",
            board_info_kind::CORE => b"unknown",
            _ => &[0; canokey_platform_api::CHIP_ID_BYTES],
        };
        let n = bytes.len().min(output.len());
        output[..n].copy_from_slice(&bytes[..n]);
        n
    }
    fn serial(&mut self, out: &mut [u8; 4]) {
        out.fill(0);
    }
    fn now(&mut self) -> u32 {
        self.ticks as u32
    }
    fn uptime_ms(&mut self) -> u32 {
        self.ticks.try_into().unwrap_or(u32::MAX)
    }
    fn touched(&mut self) -> bool {
        #[cfg(feature = "ctap")]
        self.polling.clear();
        self.pressed()
    }
    fn progress(&mut self) -> bool {
        self.ticks += 1;
        true
    }
    fn led(&mut self, _: bool) {}
    #[cfg(feature = "ctap")]
    fn wink(&mut self) {
        self.polling.start(self.ticks as u32);
    }
}
pub type Backend = canokey_platform_api::BackendTypes<
    storage::Records,
    canokey_crypto_backend::CryptoBackend,
    Clock,
    MemoryBackend,
>;
pub struct Card {
    core: Core,
    pub records: storage::Records,
    pub clock: Clock,
    crypto: canokey_crypto_backend::CryptoBackend,
    memory: MemoryBackend,
}
impl Card {
    /// # Safety
    /// All native crypto use must be serialized for the lifetime of this card.
    pub unsafe fn new() -> Self {
        Self {
            core: Core::new(),
            records: storage::Records::new(),
            clock: Clock {
                ticks: 0,
                #[cfg(feature = "ctap")]
                polling: canokey_platform_api::Wink::new(),
            },
            crypto: unsafe { canokey_crypto_backend::CryptoBackend::new() },
            memory: MemoryBackend,
        }
    }
    pub fn run<T>(&mut self, action: impl FnOnce(&mut Core, &mut Platform<'_, Backend>) -> T) -> T {
        action(
            &mut self.core,
            &mut Platform::new(
                &mut self.records,
                &mut self.crypto,
                &mut self.clock,
                &self.memory,
            ),
        )
    }
    pub fn install(&mut self) -> bool {
        self.run(|core, p| core.install(p).is_ok())
    }
    pub fn reset(&mut self) {
        self.run(|core, p| core.reset(p));
    }
    pub fn slot_power(&mut self) {
        self.run(|core, p| core.slot_power(p));
    }
    pub fn exchange(&mut self, input: &[u8], output: &mut [u8]) -> Option<usize> {
        self.exchange_owner(CCID_OWNER, input, output)
    }
    pub fn exchange_owner(&mut self, owner: u8, input: &[u8], output: &mut [u8]) -> Option<usize> {
        self.run(|core, p| {
            let reply = core.receive(owner, input, p);
            core.transmit(reply, output, p).ok()
        })
    }
    #[cfg(feature = "pass")]
    pub fn touch(&mut self, index: u8, output: &mut [u8]) -> Option<usize> {
        self.run(|core, p| core.touch(index, output, p).ok())
    }
}
