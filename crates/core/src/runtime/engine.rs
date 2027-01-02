// SPDX-License-Identifier: Apache-2.0
//! CanoKey application composition over the shared APDU engine.
#[cfg(feature = "ctap")]
use super::owners::OWNER_CTAP;
use super::owners::{OWNER_INVALID, OWNER_NFC, OWNER_WEBUSB};
use crate::platform_api::Platform;
#[cfg(any(feature = "ctap", feature = "pass"))]
use canokey_protocol::response::StatusWord as Sw;
use canokey_transport::engine as common;
pub(super) use common::DEFAULT_APDU_LE;
pub use common::{Dispatch, InputSource, Reply, Router};
pub struct CanoKeyOwners;
impl common::OwnerPolicy for CanoKeyOwners {
    const INVALID: u8 = OWNER_INVALID;
    const NFC: u8 = OWNER_NFC;
    const EXTENDED_USB: u8 = OWNER_WEBUSB;
}
#[cfg(feature = "ctap")]
#[must_use = "close the native workspace on completion or abort"]
pub struct HidLease(core::num::NonZeroU32);

#[cfg(feature = "ctap")]
use super::registry::NativePhase;
#[cfg(feature = "ctap")]
pub enum NativeHandoff {
    None,
    Retained(u8),
    Revoked,
}
#[cfg(feature = "ctap")]
impl common::Handoff for NativeHandoff {
    const INITIAL: Self = Self::None;
    fn recovered_owner(&self, owner: Option<u8>) -> Option<u8> {
        if owner != Some(OWNER_CTAP) {
            return owner;
        }
        match self {
            Self::Retained(id) => Some(*id),
            _ => None,
        }
    }
    fn recover<C, R: Dispatch<C>>(&mut self, owner: Option<u8>, router: &mut R, context: &mut C) {
        if owner == Some(OWNER_CTAP) {
            match core::mem::replace(self, Self::None) {
                // A full reset already revokes CTAP and also drops suspended card grants.
                Self::Revoked => router.reset(context),
                Self::None | Self::Retained(_) => router.yield_native(context),
            }
        }
    }
}
#[cfg(not(feature = "ctap"))]
pub type NativeHandoff = ();
pub type Runtime<R> = common::Runtime<R, CanoKeyOwners, NativeHandoff>;
#[repr(transparent)]
pub struct Core {
    runtime: Runtime<super::registry::Registry>,
}
impl core::ops::Deref for Core {
    type Target = Runtime<super::registry::Registry>;
    fn deref(&self) -> &Self::Target {
        &self.runtime
    }
}
impl core::ops::DerefMut for Core {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.runtime
    }
}
impl Core {
    pub const fn new() -> Self {
        Self {
            runtime: Runtime::with_router(super::registry::Registry::new()),
        }
    }
    /// A class reset cannot close a foreign response or erase a borrowed
    /// workspace. Revoke a suspended APDU context at its next handoff.
    pub fn reset_apdu_interface(
        &mut self,
        interface: u8,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) {
        if self.runtime.owner() == Some(interface) {
            self.runtime.reset(p);
        }
        #[cfg(feature = "ctap")]
        if matches!(self.runtime.handoff_mut(), NativeHandoff::Retained(id) if *id == interface) {
            *self.runtime.handoff_mut() = NativeHandoff::Revoked;
        }
    }

    #[cfg(feature = "ctap")]
    pub fn reset_hid(&mut self, p: &mut Platform<'_, impl crate::platform_api::Backends>) {
        let router = self.runtime.router_mut();
        router.revoke_ctap(p);
        if router.native_pending() {
            router.close_ctap(p);
        }
    }

    /// Reserve parser backing without taking ownership or replacing an APDU CTAP session.
    #[cfg(feature = "ctap")]
    pub fn begin_ctap(
        &mut self,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Option<HidLease> {
        if !self.runtime.can_preempt() {
            return None;
        }
        let router = self.runtime.router_mut();
        // Zero is reserved for the absent lease in the HID input slot.
        let generation = core::num::NonZeroU32::new(router.native.generation.wrapping_add(1))
            .unwrap_or(core::num::NonZeroU32::MIN);
        router.native.generation = generation.get();
        router.native.phase = NativePhase::Parsing;
        router.begin_hid_request(p);
        Some(HidLease(generation))
    }
    #[cfg(feature = "ctap")]
    fn holds(&self, lease: &HidLease, phase: NativePhase) -> bool {
        let native = &self.runtime.router().native;
        native.phase == phase && native.generation == lease.0.get()
    }
    #[cfg(feature = "ctap")]
    pub fn consume_hid_request(&mut self, lease: &HidLease, bytes: &[u8]) -> Result<(), Sw> {
        if !self.holds(lease, NativePhase::Parsing) {
            return Err(Sw::CONDITIONS_NOT_SATISFIED);
        }
        self.runtime.router_mut().consume_hid_request(bytes)
    }
    // The last staging read succeeded and PKE has been returned. Only now
    // can a native command take ownership or replace an APDU CTAP session.
    #[cfg(feature = "ctap")]
    pub fn finish_hid_request(
        &mut self,
        lease: &HidLease,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<usize, Sw> {
        if !self.holds(lease, NativePhase::Parsing) {
            return Err(Sw::CONDITIONS_NOT_SATISFIED);
        }
        if !self.runtime.router().has_hid_request() {
            return Err(Sw::WRONG_LENGTH);
        }
        if self.runtime.owner() != Some(OWNER_CTAP) {
            let previous = self.runtime.replace_owner(Some(OWNER_CTAP));
            *self.runtime.handoff_mut() =
                previous.map_or(NativeHandoff::None, NativeHandoff::Retained);
        }
        let router = self.runtime.router_mut();
        let length = router.finish_hid_request(p);
        router.native.phase = NativePhase::Response;
        Ok(length)
    }
    #[cfg(feature = "ctap")]
    pub fn read_ctap(
        &mut self,
        lease: &HidLease,
        offset: usize,
        out: &mut [u8],
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(), Sw> {
        if !self.holds(lease, NativePhase::Response) {
            return Err(Sw::CONDITIONS_NOT_SATISFIED);
        }
        self.runtime.router_mut().read_ctap(offset, out, p)
    }
    #[cfg(feature = "ctap")]
    pub fn close_ctap(
        &mut self,
        lease: HidLease,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) {
        let router = self.runtime.router_mut();
        if router.native_pending() && router.native.generation == lease.0.get() {
            router.close_ctap(p);
        }
    }
    pub const fn applet_count() -> u8 {
        cfg!(feature = "admin") as u8
            + cfg!(feature = "oath") as u8
            + cfg!(feature = "openpgp") as u8
            + cfg!(feature = "piv") as u8
            + cfg!(feature = "ndef") as u8
            + cfg!(feature = "ctap") as u8
    }
    #[cfg(feature = "pass")]
    pub fn touch(
        &self,
        index: u8,
        out: &mut [u8],
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<usize, Sw> {
        self.runtime.router().touch(index, out, p)
    }
    #[cfg(feature = "pass")]
    pub fn challenge(
        &self,
        index: u8,
        input: &[u8],
        out: &mut [u8; 20],
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(), Sw> {
        self.runtime.router().challenge(index, input, out, p)
    }
}
impl Default for Core {
    fn default() -> Self {
        Self::new()
    }
}
