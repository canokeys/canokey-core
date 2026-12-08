// SPDX-License-Identifier: Apache-2.0
//! Attestation material is provisioned by ADMIN, never synthesized at runtime.
#[cfg(feature = "admin")]
use crate::{
    platform_api::{KeyOperation, Platform, Record, alg},
    runtime::workspace::Workspace,
};
#[cfg(feature = "admin")]
use canokey_ctap::provision::PRIVATE_KEY_BYTES;
#[cfg(feature = "admin")]
use canokey_platform_api::{Crypto as _, Memory as _, Storage as _};
#[cfg(feature = "admin")]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Error {
    Length,
    Invalid,
    Storage,
    NoSpace,
    NotActive,
}

pub(crate) const CERT_LIMIT: usize = 1152;
pub(super) const AAGUID: [u8; 16] = [
    0x24, 0x4e, 0xb2, 0x9e, 0xe0, 0x90, 0x4e, 0x49, 0x81, 0xfe, 0x1f, 0x20, 0xf8, 0xd3, 0xb8, 0xf4,
];
#[cfg(feature = "admin")]
pub(crate) fn install_key(
    key: &mut [u8; PRIVATE_KEY_BYTES],
    w: &mut Workspace,
    p: &mut Platform<'_, impl crate::platform_api::Backends>,
) -> Result<(), Error> {
    w.clear(p.memory);
    w.key.bytes[..PRIVATE_KEY_BYTES].copy_from_slice(key);
    p.memory.wipe(key);
    let result = (|| {
        p.crypto
            .key_operation(KeyOperation::Validate, alg::P384, &mut w.key, &[], w.output)
            .map_err(|_| Error::Invalid)?;
        p.storage
            .replace(
                Record::CtapAttestationKey,
                &w.key.bytes[..PRIVATE_KEY_BYTES],
            )
            .map_err(storage_error)?;
        super::settings::save(&super::settings::Sm2::DEFAULT.encode(), p)
    })();
    w.clear(p.memory);
    result
}

#[cfg(feature = "admin")]
pub(crate) struct Certificate(canokey_ctap::provision::Certificate);
#[cfg(feature = "admin")]
fn storage_error(error: crate::platform_api::StorageError) -> Error {
    if error == crate::platform_api::StorageError::NoSpace {
        Error::NoSpace
    } else {
        Error::Storage
    }
}
#[cfg(feature = "admin")]
fn stage_error(
    error: canokey_ctap::provision::StageError<crate::platform_api::StorageError>,
) -> Error {
    use canokey_ctap::provision::StageError;
    match error {
        StageError::Source(error) => storage_error(error),
        StageError::Length => Error::Length,
        StageError::NotActive => Error::NotActive,
    }
}
#[cfg(feature = "admin")]
impl Certificate {
    pub const fn new() -> Self {
        Self(canokey_ctap::provision::Certificate::new())
    }
    pub fn active(&self) -> bool {
        self.0.active()
    }
    pub fn begin(
        &mut self,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(), Error> {
        self.0
            .begin(&mut super::adapter::CertificateStage(p.storage))
            .map_err(stage_error)
    }
    pub fn append(
        &mut self,
        used: &mut usize,
        bytes: &[u8],
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(), Error> {
        self.0
            .append(
                used,
                bytes,
                CERT_LIMIT,
                &mut super::adapter::CertificateStage(p.storage),
            )
            .map_err(stage_error)
    }
    pub fn commit(
        &mut self,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(), Error> {
        self.0
            .commit(&mut super::adapter::CertificateStage(p.storage))
            .map_err(stage_error)
    }
    pub fn abort(&mut self, p: &mut Platform<'_, impl crate::platform_api::Backends>) {
        self.0
            .abort(&mut super::adapter::CertificateStage(p.storage));
    }
}
