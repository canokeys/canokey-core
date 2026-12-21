// SPDX-License-Identifier: Apache-2.0
//! Translate the product MAC selectors and clear unused output bytes.
#[cfg(feature = "oath")]
use canokey_crypto_native::api::HmacSha1;
#[cfg(any(feature = "ctap", feature = "oath"))]
use canokey_crypto_native::api::HmacSha512;
use canokey_crypto_native::{Native, api::HmacSha256};
use canokey_platform_api::CryptoError;

pub(crate) fn mac(
    native: &mut Native,
    algorithm: u8,
    key: &[u8],
    input: &[u8],
    out: &mut [u8; 64],
) -> Result<(), CryptoError> {
    // Native MAC selectors: 0x01/0x02/0x03 = HMAC-SHA-1/256/512.
    #[cfg(feature = "oath")]
    const SHA1: u8 = 0x01;
    const SHA256: u8 = 0x02;
    #[cfg(any(feature = "ctap", feature = "oath"))]
    const SHA512: u8 = 0x03;
    out.fill(0);
    match algorithm {
        #[cfg(feature = "oath")]
        SHA1 => native.hmac_sha1(key, input, out.first_chunk_mut().unwrap()),
        SHA256 => native.hmac_sha256(key, input, out.first_chunk_mut().unwrap()),
        #[cfg(any(feature = "ctap", feature = "oath"))]
        SHA512 => native.hmac_sha512(key, input, out),
        _ => return Err(CryptoError::Failure),
    }
    Ok(())
}
