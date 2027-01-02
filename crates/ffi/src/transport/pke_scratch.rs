// SPDX-License-Identifier: Apache-2.0
use crate::entry::{Provider, Staging};
use canokey_core::runtime::owners::{
    OWNER_CCID, OWNER_CTAP, OWNER_INVALID, OWNER_NFC, OWNER_WEBUSB,
};
use canokey_platform_api::PKE_LEASE_CTAP;

const _: () = assert!(!matches!(
    PKE_LEASE_CTAP,
    OWNER_INVALID | OWNER_CCID | OWNER_CTAP | OWNER_WEBUSB | OWNER_NFC
));
// HID and NFC record the selected backing in their request state. Only
// a successful staging acquisition can reach this cleanup path.
pub fn close_acquired<P: Provider>() {
    // Failed cleanup must halt before another request can reuse secrets.
    assert!(P::Staging::clear());
    assert!(P::Staging::release(PKE_LEASE_CTAP));
}
#[inline(always)]
pub fn acquire<P: Provider>() -> bool {
    P::Staging::acquire(PKE_LEASE_CTAP)
}
pub fn capacity<P: Provider>() -> usize {
    P::Staging::capacity()
}
#[inline(always)]
pub fn read<P: Provider>(offset: usize, out: &mut [u8]) -> bool {
    P::Staging::read(offset, out)
}
#[inline(always)]
pub fn write<P: Provider>(offset: usize, bytes: &[u8]) -> bool {
    P::Staging::write(offset, bytes)
}
