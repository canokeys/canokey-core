// SPDX-License-Identifier: Apache-2.0
pub(crate) mod attestation;
mod codec;
mod ga;
mod import;
mod pin;
mod protocol;
mod repository;
mod wire;

pub use protocol::{AID, CAPACITY, Piv};

/// Operation-local scratch. Borrow the array in place so early returns
/// (including partial reads) wipe the same bytes the backend received.
struct Secret<'a, M: canokey_platform_api::Memory + ?Sized, const N: usize> {
    memory: &'a M,
    bytes: [u8; N],
}

impl<'a, M: canokey_platform_api::Memory + ?Sized, const N: usize> Secret<'a, M, N> {
    fn new(memory: &'a M) -> Self {
        Self {
            memory,
            bytes: [0; N],
        }
    }
}

impl<M: canokey_platform_api::Memory + ?Sized, const N: usize> Drop for Secret<'_, M, N> {
    fn drop(&mut self) {
        self.memory.wipe(&mut self.bytes);
    }
}
