// SPDX-License-Identifier: Apache-2.0
#![no_std]
//! Cryptographic primitive adapter. Policy and protocol stay in safe Rust.
use canokey_platform_api::{Crypto, CryptoError};

/// Native platform capability, created only at the serialized FFI boundary.
/// Each `Crypto` method is compiled under the same applet condition as the
/// trait method, so an applet enabled in platform-api without the matching
/// crypto-backend applet fails to build instead of returning Failure.
/// The native token keeps this session on the owning thread.
pub struct CryptoBackend {
    _native: canokey_crypto_native::Native,
}

impl CryptoBackend {
    /// # Safety
    /// All native platform access, including callbacks and other backend values,
    /// must remain serialized for this value's entire lifetime. Native global
    /// storage, crypto scratch and presence state are not independently locked.
    /// The platform must meet the provider contract of
    /// [`canokey_crypto_native::Native::new`].
    pub unsafe fn new() -> Self {
        Self {
            // SAFETY: the caller owns the complete native session.
            _native: unsafe { canokey_crypto_native::Native::new() },
        }
    }
}

#[cfg(feature = "platform-mac")]
mod mac;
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
    fn ck_sha384_init(state: *mut canokey_platform_api::HashState) -> i32;
    fn ck_sha384_update(
        state: *mut canokey_platform_api::HashState,
        input: *const u8,
        n: usize,
    ) -> i32;
    fn ck_sha384_final(
        state: *mut canokey_platform_api::HashState,
        out: *mut u8,
        capacity: usize,
    ) -> i32;
}
#[cfg(feature = "platform-stream")]
mod stream;
#[cfg(feature = "piv")]
unsafe extern "C" {
    fn ck_crypto_aes192(key: *const u8, input: *const u8, out: *mut u8) -> i32;
}
#[cfg(feature = "ctap")]
unsafe extern "C" {
    fn ck_crypto_p384_sign(scalar: *const u8, digest: *const u8, out: *mut u8) -> i32;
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
    feature = "platform-random"
))]
fn rc_unit(n: i32) -> Result<(), CryptoError> {
    if n == 0 {
        Ok(())
    } else {
        Err(CryptoError::Failure)
    }
}

// Every method forwards to a module or C import. `#[inline]` keeps them
// instantiated in the caller's crate, as the earlier generic impl was, so
// callers reach `stream::operate`/`key::operate` directly instead of through a
// wrapper with an extra stack argument (NFCC +24 bytes without it).
impl Crypto for CryptoBackend {
    #[cfg(feature = "ctap")]
    #[inline]
    fn p384_sign(
        &mut self,
        scalar: &[u8; 48],
        digest: &[u8; 48],
        out: &mut [u8; 96],
    ) -> Result<(), CryptoError> {
        rc_unit(unsafe { ck_crypto_p384_sign(scalar.as_ptr(), digest.as_ptr(), out.as_mut_ptr()) })
    }

    #[cfg(feature = "ctap")]
    #[inline]
    fn sha256(&mut self, input: &[u8], out: &mut [u8; 32]) -> Result<(), CryptoError> {
        use canokey_crypto_native::api::Sha256;
        self._native.sha256(input, out);
        Ok(())
    }
    #[cfg(feature = "ctap")]
    #[inline]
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
    #[inline]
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
                canokey_platform_api::DigestOperation::Sha384Init => ck_sha384_init(state),
                canokey_platform_api::DigestOperation::Sha384Update => {
                    ck_sha384_update(state, input.as_ptr(), input.len())
                }
                canokey_platform_api::DigestOperation::Sha384Final => {
                    ck_sha384_final(state, out.as_mut_ptr(), out.len())
                }
            }
        })
    }
    #[cfg(any(feature = "piv", feature = "ctap"))]
    #[inline]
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
    #[inline]
    fn rewind_public(&mut self, scratch: &mut canokey_platform_api::CryptoScratch) -> bool {
        stream::rewind_public(scratch)
    }

    #[cfg(feature = "piv")]
    #[inline]
    fn aes192(
        &mut self,
        key: &[u8; 24],
        input: &[u8; 16],
        out: &mut [u8; 16],
    ) -> Result<(), CryptoError> {
        rc_unit(unsafe { ck_crypto_aes192(key.as_ptr(), input.as_ptr(), out.as_mut_ptr()) })
    }

    #[cfg(any(feature = "openpgp", feature = "piv", feature = "ctap"))]
    #[inline]
    fn key_operation(
        &mut self,
        op: canokey_platform_api::KeyOperation,
        algorithm: u8,
        key: &mut canokey_platform_api::KeyMaterial,
        input: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        key::operate(&mut self._native, op, algorithm, key, input, out)
    }

    #[inline]
    fn mac(
        &mut self,
        algorithm: u8,
        key: &[u8],
        input: &[u8],
        out: &mut [u8; 64],
    ) -> Result<(), CryptoError> {
        #[cfg(feature = "platform-mac")]
        {
            mac::mac(&mut self._native, algorithm, key, input, out)
        }
        #[cfg(not(feature = "platform-mac"))]
        {
            let _ = (algorithm, key, input, out);
            Err(CryptoError::Failure)
        }
    }
    #[inline]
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
    #[inline]
    fn hmac_sha1(&mut self, key: &[u8; 20], input: &[u8], out: &mut [u8; 20]) {
        #[cfg(feature = "platform-hmac")]
        {
            use canokey_crypto_native::api::HmacSha1;
            self._native.hmac_sha1(key, input, out);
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
