// SPDX-License-Identifier: Apache-2.0
use KeyOperation::*;
use canokey_platform_api::{
    CryptoError, KeyMaterial, KeyOperation, RSA_OUTPUT_BYTES, alg, curve448,
};

unsafe extern "C" {
    fn ck_key_ec_generate(alg: u8, key: *mut KeyMaterial, public_out: *mut u8) -> i32;
    fn ck_key_ec_validate(alg: u8, key: *mut KeyMaterial) -> i32;
    fn ck_key_ec_sign(
        alg: u8,
        key: *mut KeyMaterial,
        input: *const u8,
        len: usize,
        out: *mut u8,
        capacity: usize,
    ) -> i32;
    #[cfg(feature = "ctap")]
    fn ck_key_es384_sign(
        key: *mut KeyMaterial,
        input: *const u8,
        len: usize,
        out: *mut u8,
        capacity: usize,
    ) -> i32;
    fn ck_key_ec_agree(
        alg: u8,
        key: *mut KeyMaterial,
        input: *const u8,
        len: usize,
        out: *mut u8,
    ) -> i32;
    #[cfg(any(feature = "ctap", feature = "piv"))]
    fn ck_sm2_message_digest(key: *mut u8, input: *const u8, len: usize, out: *mut u8) -> i32;
    #[cfg(feature = "piv")]
    fn ck_sm2_exchange(key: *mut u8, input: *const u8, len: usize, out: *mut u8) -> i32;
    #[cfg(feature = "stack-report")]
    fn ck_platform_stack_context(op: u8, alg: u8);
}

pub(super) fn operate(
    native: &mut canokey_crypto_native::Native,
    op: KeyOperation,
    algorithm: u8,
    key: &mut KeyMaterial,
    input: &[u8],
    out: &mut [u8],
) -> Result<usize, CryptoError> {
    if algorithm <= alg::SM2 {
        if out.len() < RSA_OUTPUT_BYTES && !matches!(op, EcSign | EcSignSha384) {
            return Err(CryptoError::Failure);
        }
    } else {
        let width = match algorithm {
            alg::ED448 if cfg!(any(feature = "ctap", feature = "piv", feature = "openpgp")) => {
                curve448::ED448_BYTES
            }
            alg::X448 if cfg!(any(feature = "piv", feature = "openpgp")) => curve448::X448_BYTES,
            _ => return Err(CryptoError::Failure),
        };
        if matches!(op, Public | Agree | GeneratePublic) && out.len() < width {
            return Err(CryptoError::Failure);
        }
    }
    #[cfg(feature = "stack-report")]
    // SAFETY: The serialized backend reports only byte-sized selectors.
    unsafe {
        ck_platform_stack_context(op as u8, algorithm)
    };
    if (alg::RSA2048..=alg::RSA4096).contains(&algorithm) {
        #[cfg(feature = "platform-rsa")]
        if out.len() >= RSA_OUTPUT_BYTES {
            return rsa::operate(op, algorithm, key, input, out);
        }
        return Err(CryptoError::Failure);
    }
    if (!cfg!(feature = "platform-x25519") && algorithm == alg::X25519)
        || (!cfg!(any(feature = "ctap", feature = "piv")) && algorithm == alg::SM2)
    {
        return Err(CryptoError::Failure);
    }
    let (data, len) = (input.as_ptr(), input.len());
    let (dst, capacity) = (out.as_mut_ptr(), out.len());
    let n = match op {
        Generate | GeneratePublic => {
            let public = if matches!(op, GeneratePublic) {
                dst
            } else {
                core::ptr::null_mut()
            };
            // SAFETY: The C adapter checks KeyMaterial layout at build time.
            // Generation accepts null or the full public width reserved above.
            unsafe { ck_key_ec_generate(algorithm, key, public) }
        }
        // SAFETY: The serialized backend owns the whole key workspace.
        Validate => unsafe { ck_key_ec_validate(algorithm, key) },
        Public => native.public_from_workspace(algorithm, &mut key.bytes, out),
        // SAFETY: Both signers check the supplied capacity before writing.
        EcSign => unsafe { ck_key_ec_sign(algorithm, key, data, len, dst, capacity) },
        #[cfg(feature = "ctap")]
        // SAFETY: The same slice bounds apply after hashing the message.
        EcSignSha384 if algorithm == alg::P384 => unsafe {
            ck_key_es384_sign(key, data, len, dst, capacity)
        },
        // SAFETY: The input is length-delimited and the output covers the selected curve.
        Agree => unsafe { ck_key_ec_agree(algorithm, key, data, len, dst) },
        #[cfg(any(feature = "ctap", feature = "piv"))]
        // SAFETY: SM2 uses the aligned key payload and a full-width output reservation.
        Sm2MessageDigest if algorithm == alg::SM2 => unsafe {
            ck_sm2_message_digest(key.bytes.as_mut_ptr(), data, len, dst)
        },
        #[cfg(feature = "piv")]
        // SAFETY: The SM2 exchange receives the same disjoint, bounded buffers.
        Sm2Exchange if algorithm == alg::SM2 => unsafe {
            ck_sm2_exchange(key.bytes.as_mut_ptr(), data, len, dst)
        },
        _ => return Err(CryptoError::Failure),
    };
    // A negative status casts above the maximum length of a Rust slice.
    if n as usize > out.len() {
        Err(CryptoError::Failure)
    } else {
        Ok(n as usize)
    }
}

#[cfg(feature = "platform-rsa")]
mod rsa {
    use super::*;

    unsafe extern "C" {
        fn rsa_generate_key(key: *mut KeyMaterial, bits: u16) -> i32;
        fn rsa_check_crt_with_scratch(
            key: *const KeyMaterial,
            scratch: *mut u8,
            capacity: usize,
        ) -> i32;
        fn rsa_get_public_key(key: *mut KeyMaterial, out: *mut u8) -> i32;
        fn rsa_private(key: *const KeyMaterial, input: *const u8, out: *mut u8) -> i32;
        fn rsa_sign_pkcs_v15(
            key: *const KeyMaterial,
            input: *const u8,
            len: usize,
            out: *mut u8,
        ) -> i32;
        fn rsa_decrypt_pkcs_v15(
            key: *const KeyMaterial,
            input: *const u8,
            len: *mut usize,
            out: *mut u8,
            invalid: *mut u8,
        ) -> i32;
    }

    #[inline(never)]
    pub(super) fn operate(
        op: KeyOperation,
        algorithm: u8,
        key: &mut KeyMaterial,
        input: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        const MIN_BITS: u16 = 2048;
        const BITS_STEP: u16 = 1024;
        // RFC 8017 requires at least 11 octets of PKCS#1 v1.5 overhead.
        const PKCS1_OVERHEAD: usize = 11;

        key.bits = MIN_BITS + BITS_STEP * u16::from(algorithm - alg::RSA2048);
        let width = usize::from(key.bits) / 8;
        let mut written = width;
        let output = out.as_mut_ptr();
        let status = match op {
            Generate | GeneratePublic => {
                // SAFETY: The caller checked the selector and supplied the full key workspace.
                let status = unsafe { rsa_generate_key(key, key.bits) };
                if matches!(op, Generate) {
                    written = 0;
                    status
                } else {
                    super::super::rc_unit(status)?;
                    // SAFETY: The generated key and output cover one modulus.
                    unsafe { rsa_get_public_key(key, output) }
                }
            }
            Validate => {
                written = 0;
                // SAFETY: The caller reserved RSA_OUTPUT_BYTES of disjoint scratch.
                unsafe { rsa_check_crt_with_scratch(key, output, RSA_OUTPUT_BYTES) }
            }
            // SAFETY: The output holds the complete modulus, at every supported width.
            Public => unsafe { rsa_get_public_key(key, output) },
            // SAFETY: The input is exactly one modulus and output has at least that width.
            RsaRaw if input.len() == width => unsafe { rsa_private(key, input.as_ptr(), output) },
            RsaPkcs1Sign if input.len() <= width - PKCS1_OVERHEAD => {
                // SAFETY: The padded input fits one modulus, as does the signature.
                unsafe { rsa_sign_pkcs_v15(key, input.as_ptr(), input.len(), output) }
            }
            RsaPkcs1Decipher if input.len() == width => {
                let mut invalid = 0;
                written = 0;
                // SAFETY: Both buffers cover one modulus. Status and length are distinct locals.
                let status = unsafe {
                    rsa_decrypt_pkcs_v15(key, input.as_ptr(), &mut written, output, &mut invalid)
                };
                if invalid != 0 {
                    return Err(CryptoError::InvalidPadding);
                }
                status
            }
            _ => return Err(CryptoError::Failure),
        };
        super::super::rc_unit(status)?;
        if written > width {
            return Err(CryptoError::Failure);
        }
        Ok(written)
    }
}
