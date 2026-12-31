// SPDX-License-Identifier: Apache-2.0
//! Explicit `Crypto` stubs for test doubles.
//!
//! `Crypto` methods are gated by this crate's applet features. A caller's own
//! features need not match them under Cargo feature unification, so each stub
//! is emitted by a helper macro selected here, with this crate's features: it
//! expands to the method exactly when the trait declares it.

/// Implement the listed optional `Crypto` methods as unsupported: fallible
/// methods return `CryptoError::Failure`, `rewind_public` returns `false` and
/// the infallible PASS HMAC method panics on unexpected use.
/// Methods the trait does not declare under the current features expand to
/// nothing. Use only in test doubles; production backends implement every
/// method their applets need.
///
/// ```ignore
/// impl Crypto for NoCrypto {
///     canokey_platform_api::unsupported_crypto!(p384_sign, sha256, stream);
///     // mac and random are always required.
/// }
/// ```
#[macro_export]
macro_rules! unsupported_crypto {
    ($($method:ident),* $(,)?) => {
        $($crate::__unsupported_crypto_method!($method);)*
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __unsupported_crypto_method {
    (hmac_sha1) => {
        $crate::__unsupported_crypto_hmac_sha1!();
    };
    (p384_sign) => {
        $crate::__unsupported_crypto_p384_sign!();
    };
    (sha256) => {
        $crate::__unsupported_crypto_sha256!();
    };
    (aes256_cbc) => {
        $crate::__unsupported_crypto_aes256_cbc!();
    };
    (digest) => {
        $crate::__unsupported_crypto_digest!();
    };
    (stream) => {
        $crate::__unsupported_crypto_stream!();
    };
    (rewind_public) => {
        $crate::__unsupported_crypto_rewind_public!();
    };
    (aes192) => {
        $crate::__unsupported_crypto_aes192!();
    };
    (key_operation) => {
        $crate::__unsupported_crypto_key_operation!();
    };
}

// Each pair below must use the same condition as the trait method.

#[cfg(feature = "pass")]
#[doc(hidden)]
#[macro_export]
macro_rules! __unsupported_crypto_hmac_sha1 {
    () => {
        fn hmac_sha1(&mut self, _: &[u8; 20], _: &[u8], _: &mut [u8; 20]) {
            panic!("unexpected PASS HMAC")
        }
    };
}
#[cfg(not(feature = "pass"))]
#[doc(hidden)]
#[macro_export]
macro_rules! __unsupported_crypto_hmac_sha1 {
    () => {};
}

#[cfg(feature = "ctap")]
#[doc(hidden)]
#[macro_export]
macro_rules! __unsupported_crypto_p384_sign {
    () => {
        fn p384_sign(
            &mut self,
            _: &[u8; 48],
            _: &[u8; 48],
            _: &mut [u8; 96],
        ) -> Result<(), $crate::CryptoError> {
            Err($crate::CryptoError::Failure)
        }
    };
}
#[cfg(not(feature = "ctap"))]
#[doc(hidden)]
#[macro_export]
macro_rules! __unsupported_crypto_p384_sign {
    () => {};
}

#[cfg(feature = "ctap")]
#[doc(hidden)]
#[macro_export]
macro_rules! __unsupported_crypto_sha256 {
    () => {
        fn sha256(&mut self, _: &[u8], _: &mut [u8; 32]) -> Result<(), $crate::CryptoError> {
            Err($crate::CryptoError::Failure)
        }
    };
}
#[cfg(not(feature = "ctap"))]
#[doc(hidden)]
#[macro_export]
macro_rules! __unsupported_crypto_sha256 {
    () => {};
}

#[cfg(feature = "ctap")]
#[doc(hidden)]
#[macro_export]
macro_rules! __unsupported_crypto_aes256_cbc {
    () => {
        fn aes256_cbc(
            &mut self,
            _: bool,
            _: &[u8; 32],
            _: &[u8; 16],
            _: &mut [u8],
        ) -> Result<(), $crate::CryptoError> {
            Err($crate::CryptoError::Failure)
        }
    };
}
#[cfg(not(feature = "ctap"))]
#[doc(hidden)]
#[macro_export]
macro_rules! __unsupported_crypto_aes256_cbc {
    () => {};
}

#[cfg(any(feature = "piv", feature = "ctap"))]
#[doc(hidden)]
#[macro_export]
macro_rules! __unsupported_crypto_digest {
    () => {
        fn digest(
            &mut self,
            _: $crate::DigestOperation,
            _: &mut $crate::HashState,
            _: &[u8],
            _: &mut [u8],
        ) -> Result<(), $crate::CryptoError> {
            Err($crate::CryptoError::Failure)
        }
    };
}
#[cfg(not(any(feature = "piv", feature = "ctap")))]
#[doc(hidden)]
#[macro_export]
macro_rules! __unsupported_crypto_digest {
    () => {};
}

#[cfg(any(feature = "piv", feature = "ctap"))]
#[doc(hidden)]
#[macro_export]
macro_rules! __unsupported_crypto_stream {
    () => {
        fn stream(
            &mut self,
            _: $crate::StreamOperation,
            _: u8,
            _: &mut $crate::CryptoScratch,
            _: &[u8],
            _: &mut [u8],
        ) -> Result<usize, $crate::CryptoError> {
            Err($crate::CryptoError::Failure)
        }
    };
}
#[cfg(not(any(feature = "piv", feature = "ctap")))]
#[doc(hidden)]
#[macro_export]
macro_rules! __unsupported_crypto_stream {
    () => {};
}

#[cfg(feature = "ctap")]
#[doc(hidden)]
#[macro_export]
macro_rules! __unsupported_crypto_rewind_public {
    () => {
        fn rewind_public(&mut self, _: &mut $crate::CryptoScratch) -> bool {
            false
        }
    };
}
#[cfg(not(feature = "ctap"))]
#[doc(hidden)]
#[macro_export]
macro_rules! __unsupported_crypto_rewind_public {
    () => {};
}

#[cfg(feature = "piv")]
#[doc(hidden)]
#[macro_export]
macro_rules! __unsupported_crypto_aes192 {
    () => {
        fn aes192(
            &mut self,
            _: &[u8; 24],
            _: &[u8; 16],
            _: &mut [u8; 16],
        ) -> Result<(), $crate::CryptoError> {
            Err($crate::CryptoError::Failure)
        }
    };
}
#[cfg(not(feature = "piv"))]
#[doc(hidden)]
#[macro_export]
macro_rules! __unsupported_crypto_aes192 {
    () => {};
}

#[cfg(any(feature = "openpgp", feature = "piv", feature = "ctap"))]
#[doc(hidden)]
#[macro_export]
macro_rules! __unsupported_crypto_key_operation {
    () => {
        fn key_operation(
            &mut self,
            _: $crate::KeyOperation,
            _: u8,
            _: &mut $crate::KeyMaterial,
            _: &[u8],
            _: &mut [u8],
        ) -> Result<usize, $crate::CryptoError> {
            Err($crate::CryptoError::Failure)
        }
    };
}
#[cfg(not(any(feature = "openpgp", feature = "piv", feature = "ctap")))]
#[doc(hidden)]
#[macro_export]
macro_rules! __unsupported_crypto_key_operation {
    () => {};
}
