// SPDX-License-Identifier: Apache-2.0
//! Test bridge for the Rust HMAC through the `Crypto` contract. Products link
//! it with their own SHA implementation; tests/native/mac_crypto.c drives it.
use canokey_crypto_backend::CryptoBackend;
use canokey_platform_api::Crypto;

/// # Safety
/// Key and input are valid for their lengths (or zero-length); out holds 64
/// bytes and does not overlap them. The fixture calls serially.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ck_test_mac(
    algorithm: u8,
    key: *const u8,
    key_len: usize,
    input: *const u8,
    len: usize,
    out: *mut [u8; 64],
) -> i32 {
    unsafe {
        let key = if key_len == 0 {
            &[]
        } else {
            core::slice::from_raw_parts(key, key_len)
        };
        let input = if len == 0 {
            &[]
        } else {
            core::slice::from_raw_parts(input, len)
        };
        CryptoBackend::new()
            .mac(algorithm, key, input, &mut *out)
            .map_or(-1, |()| 0)
    }
}

/// # Safety
/// As for [`ck_test_mac`], with a 20-byte key and output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ck_test_hmac_sha1(
    key: *const [u8; 20],
    input: *const u8,
    len: usize,
    out: *mut [u8; 20],
) {
    unsafe {
        let input = if len == 0 {
            &[]
        } else {
            core::slice::from_raw_parts(input, len)
        };
        CryptoBackend::new().hmac_sha1(&*key, input, &mut *out);
    }
}
