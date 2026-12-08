// SPDX-License-Identifier: Apache-2.0
//! Record adapters for shared material admission; callers own temporary-key erasure.
use super::{Status, provision};
use crate::platform_api::{Platform, StorageError};
use canokey_ctap::provision::{self as common, ReadError};

#[inline(never)]
pub(super) fn key(
    out: &mut [u8; common::PRIVATE_KEY_BYTES],
    p: &mut Platform<'_, impl crate::platform_api::Backends>,
) -> Result<(), StorageError> {
    common::key(&mut super::adapter::Attestation(p.storage), out).map_err(|error| match error {
        ReadError::Source(error) => error,
        ReadError::Length => StorageError::Unavailable,
    })
}

#[inline(never)]
pub(super) fn certificate(
    p: &mut Platform<'_, impl crate::platform_api::Backends>,
) -> Result<usize, Status> {
    common::certificate_length(
        &mut super::adapter::Attestation(p.storage),
        provision::CERT_LIMIT,
    )
    .map_err(|_| Status::Other)
}
