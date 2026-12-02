// SPDX-License-Identifier: Apache-2.0
//! Shared CTAP authentication primitives. Call only after request PKE release.
use super::Status;
use crate::platform_api::Platform;
use canokey_platform_api::{Crypto as _, Memory as _};
// MAC selector in the native crypto ABI: 0x02 = HMAC-SHA-256.
const HMAC_SHA256: u8 = 0x02;

pub(super) use crate::mechanisms::equal;
pub(super) fn mac(
    key: &[u8],
    input: &[u8],
    out: &mut [u8; 32],
    p: &mut Platform<'_, impl crate::platform_api::Backends>,
) -> Result<(), Status> {
    let mut full = [0; 64];
    let result = p
        .crypto
        .mac(HMAC_SHA256, key, input, &mut full)
        .map_err(|_| Status::Other);
    if result.is_ok() {
        out.copy_from_slice(&full[..32]);
    }
    p.memory.wipe(&mut full);
    result
}

/// Verify a PIN-protocol authenticator without materializing a second MAC copy.
#[inline(never)]
pub(super) fn verify_mac(
    key: &[u8],
    auth: &[u8],
    input: &[u8],
    p: &mut Platform<'_, impl crate::platform_api::Backends>,
) -> Result<(), Status> {
    let mut full = [0; 64];
    let crypto = &mut p.crypto;
    let memory = p.memory;
    let valid = canokey_ctap::client_pin::authentication::verify(
        auth,
        auth.len(),
        &mut full,
        |output| {
            crypto
                .mac(HMAC_SHA256, key, input, output.try_into().unwrap())
                .map_err(|_| Status::Other)
        },
        equal,
        |output| memory.wipe(output),
    )?;
    if valid {
        Ok(())
    } else {
        Err(Status::PinAuthInvalid)
    }
}
