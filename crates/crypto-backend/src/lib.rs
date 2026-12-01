// SPDX-License-Identifier: Apache-2.0
#![no_std]
//! Cryptographic primitive adapter. Policy and protocol stay in safe Rust.
use canokey_platform_api::{Crypto, CryptoError};

/// MAC and HMAC-SHA1 for [`CryptoBackend`]. The default forwards to the
/// product's `ck_platform_mac` / `ck_platform_hmac_sha1` callbacks; a product
/// that implements them in Rust supplies its own type instead of wrapping the
/// whole backend.
pub trait MacProvider {
    /// See [`Crypto::mac`].
    fn mac(algorithm: u8, key: &[u8], input: &[u8], out: &mut [u8; 64]) -> Result<(), CryptoError>;
    /// See [`Crypto::hmac_sha1`].
    fn hmac_sha1(key: &[u8; 20], input: &[u8], out: &mut [u8; 20]);
}

/// MAC and HMAC-SHA1 through the product's C callbacks.
pub struct CallbackMac;

impl MacProvider for CallbackMac {
    fn mac(algorithm: u8, key: &[u8], input: &[u8], out: &mut [u8; 64]) -> Result<(), CryptoError> {
        #[cfg(feature = "platform-mac")]
        {
            rc_unit(unsafe {
                ck_platform_mac(
                    algorithm,
                    key.as_ptr(),
                    key.len(),
                    input.as_ptr(),
                    input.len(),
                    out.as_mut_ptr(),
                )
            })
        }
        #[cfg(not(feature = "platform-mac"))]
        {
            let _ = (algorithm, key, input, out);
            Err(CryptoError::Failure)
        }
    }
    fn hmac_sha1(key: &[u8; 20], input: &[u8], out: &mut [u8; 20]) {
        #[cfg(feature = "platform-hmac")]
        unsafe {
            ck_platform_hmac_sha1(key.as_ptr(), input.as_ptr(), input.len(), out.as_mut_ptr());
        }
        #[cfg(not(feature = "platform-hmac"))]
        {
            // Without a provider this infallible ABI leaves output untouched.
            // Callers needing a digest must enable platform-hmac; there is no
            // failure return value as there is for mac/random.
            let _ = (key, input, out);
        }
    }
}

/// Native platform capability, created only at the serialized FFI boundary.
/// Each `Crypto` method is compiled under the same applet condition as the
/// trait method, so an applet enabled in platform-api without the matching
/// crypto-backend applet fails to build instead of returning Failure.
/// The marker prevents transferring a borrowed hardware session across threads.
pub struct CryptoBackend<M: MacProvider = CallbackMac>(
    core::marker::PhantomData<(*mut (), fn() -> M)>,
);

impl CryptoBackend {
    /// # Safety
    /// All native platform access, including callbacks and other backend values,
    /// must remain serialized for this value's entire lifetime. Native global
    /// storage, crypto scratch and presence state are not independently locked.
    pub unsafe fn new() -> Self {
        Self(core::marker::PhantomData)
    }
}

impl<M: MacProvider> CryptoBackend<M> {
    /// A backend whose MAC and HMAC-SHA1 come from `M`.
    ///
    /// # Safety
    /// As for [`CryptoBackend::new`].
    pub unsafe fn with_mac() -> Self {
        Self(core::marker::PhantomData)
    }
}

#[cfg(feature = "platform-hmac")]
unsafe extern "C" {
    fn ck_platform_hmac_sha1(key: *const u8, input: *const u8, len: usize, out: *mut u8);
}
#[cfg(feature = "platform-mac")]
unsafe extern "C" {
    fn ck_platform_mac(
        algorithm: u8,
        key: *const u8,
        key_len: usize,
        input: *const u8,
        len: usize,
        out: *mut u8,
    ) -> i32;
}
#[cfg(feature = "platform-random")]
unsafe extern "C" {
    fn ck_platform_random(out: *mut u8, len: usize) -> i32;
}
#[cfg(feature = "platform-stream")]
unsafe extern "C" {
    fn ck_digest_init(state: *mut canokey_platform_api::HashState) -> i32;
    fn ck_digest_update(
        state: *mut canokey_platform_api::HashState,
        input: *const u8,
        n: usize,
    ) -> i32;
    fn ck_digest_final(
        state: *mut canokey_platform_api::HashState,
        out: *mut u8,
        capacity: usize,
    ) -> i32;
    fn ck_digest_abort(state: *mut canokey_platform_api::HashState) -> i32;
}
#[cfg(feature = "platform-stream")]
mod stream;
#[cfg(feature = "piv")]
unsafe extern "C" {
    fn ck_crypto_aes192(key: *const u8, input: *const u8, out: *mut u8) -> i32;
}
#[cfg(feature = "ctap")]
unsafe extern "C" {
    fn ck_crypto_p256_sign(scalar: *const u8, digest: *const u8, out: *mut u8) -> i32;
    fn ck_platform_sha256(input: *const u8, length: usize, out: *mut u8);
    fn ck_platform_aes256(
        encrypt: u8,
        key: *const u8,
        iv: *const u8,
        data: *mut u8,
        length: usize,
    ) -> i32;
}
#[cfg(feature = "platform-key")]
mod key;
#[cfg(any(
    feature = "ctap",
    feature = "piv",
    feature = "platform-rsa",
    feature = "platform-stream",
    feature = "platform-mac",
    feature = "platform-random"
))]
fn rc_unit(n: i32) -> Result<(), CryptoError> {
    if n == 0 {
        Ok(())
    } else {
        Err(CryptoError::Failure)
    }
}

impl<M: MacProvider> Crypto for CryptoBackend<M> {
    #[cfg(feature = "ctap")]
    fn p256_sign(
        &mut self,
        scalar: &[u8; 32],
        digest: &[u8; 32],
        out: &mut [u8; 64],
    ) -> Result<(), CryptoError> {
        rc_unit(unsafe { ck_crypto_p256_sign(scalar.as_ptr(), digest.as_ptr(), out.as_mut_ptr()) })
    }

    #[cfg(feature = "ctap")]
    fn sha256(&mut self, input: &[u8], out: &mut [u8; 32]) -> Result<(), CryptoError> {
        unsafe {
            ck_platform_sha256(input.as_ptr(), input.len(), out.as_mut_ptr());
        }
        Ok(())
    }
    #[cfg(feature = "ctap")]
    fn aes256_cbc(
        &mut self,
        encrypt: bool,
        key: &[u8; 32],
        iv: &[u8; 16],
        data: &mut [u8],
    ) -> Result<(), CryptoError> {
        rc_unit(unsafe {
            ck_platform_aes256(
                u8::from(encrypt),
                key.as_ptr(),
                iv.as_ptr(),
                data.as_mut_ptr(),
                data.len(),
            )
        })
    }

    #[cfg(any(feature = "piv", feature = "ctap"))]
    fn digest(
        &mut self,
        op: canokey_platform_api::DigestOperation,
        state: &mut canokey_platform_api::HashState,
        input: &[u8],
        out: &mut [u8],
    ) -> Result<(), CryptoError> {
        rc_unit(unsafe {
            match op {
                canokey_platform_api::DigestOperation::Init => ck_digest_init(state),
                canokey_platform_api::DigestOperation::Update => {
                    ck_digest_update(state, input.as_ptr(), input.len())
                }
                canokey_platform_api::DigestOperation::Final => {
                    ck_digest_final(state, out.as_mut_ptr(), out.len())
                }
                canokey_platform_api::DigestOperation::Abort => ck_digest_abort(state),
            }
        })
    }
    #[cfg(any(feature = "piv", feature = "ctap"))]
    fn stream(
        &mut self,
        op: canokey_platform_api::StreamOperation,
        alg: u8,
        scratch: &mut canokey_platform_api::CryptoScratch,
        input: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        stream::operate(op, alg, scratch, input, out)
    }
    #[cfg(feature = "ctap")]
    fn rewind_public(&mut self, scratch: &mut canokey_platform_api::CryptoScratch) -> bool {
        stream::rewind_public(scratch)
    }

    #[cfg(feature = "piv")]
    fn aes192(
        &mut self,
        key: &[u8; 24],
        input: &[u8; 16],
        out: &mut [u8; 16],
    ) -> Result<(), CryptoError> {
        rc_unit(unsafe { ck_crypto_aes192(key.as_ptr(), input.as_ptr(), out.as_mut_ptr()) })
    }

    #[cfg(any(feature = "openpgp", feature = "piv", feature = "ctap"))]
    fn key_operation(
        &mut self,
        op: canokey_platform_api::KeyOperation,
        algorithm: u8,
        key: &mut canokey_platform_api::KeyMaterial,
        input: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        key::operate(op, algorithm, key, input, out)
    }

    fn mac(
        &mut self,
        algorithm: u8,
        key: &[u8],
        input: &[u8],
        out: &mut [u8; 64],
    ) -> Result<(), CryptoError> {
        M::mac(algorithm, key, input, out)
    }
    fn random(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        #[cfg(feature = "platform-random")]
        {
            rc_unit(unsafe { ck_platform_random(out.as_mut_ptr(), out.len()) })
        }
        #[cfg(not(feature = "platform-random"))]
        {
            let _ = out;
            Err(CryptoError::Failure)
        }
    }
    fn hmac_sha1(&mut self, key: &[u8; 20], input: &[u8], out: &mut [u8; 20]) {
        M::hmac_sha1(key, input, out);
    }
}
