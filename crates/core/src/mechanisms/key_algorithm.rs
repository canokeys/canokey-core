// SPDX-License-Identifier: Apache-2.0
//! Kind and private width of each stored key algorithm (`platform_api::alg`).
//! Applets keep their own supported sets and wire identifiers.
use crate::platform_api::{alg, curve448, mlkem};

/// Largest EC scalar: P-521.
#[cfg(feature = "piv")]
pub const EC_MAX_BYTES: usize = P521_BYTES;
const EC_256_BYTES: usize = 32; // also Ed25519/X25519 and ML-DSA seeds
const P384_BYTES: usize = 48;
const P521_BYTES: usize = 66;
const RSA2048_COMPONENT_BYTES: usize = 128;
const RSA3072_COMPONENT_BYTES: usize = 192;
const RSA4096_COMPONENT_BYTES: usize = 256;

/// Active bytes in one private component: an EC scalar or Edwards seed, one
/// RSA prime/CRT component (half the modulus width), or a persisted PQ seed.
/// Zero for an unknown algorithm.
#[inline(never)]
pub fn width(a: u8) -> usize {
    match a {
        alg::P256
        | alg::SECP256K1
        | alg::ED25519
        | alg::X25519
        | alg::SM2
        | alg::MLDSA65
        | alg::MLDSA44
        | alg::MLDSA87 => EC_256_BYTES,
        alg::P384 => P384_BYTES,
        alg::RSA2048 => RSA2048_COMPONENT_BYTES,
        alg::RSA3072 => RSA3072_COMPONENT_BYTES,
        alg::RSA4096 => RSA4096_COMPONENT_BYTES,
        alg::P521 => P521_BYTES,
        alg::ED448 => curve448::ED448_BYTES,
        alg::X448 => curve448::X448_BYTES,
        alg::MLKEM768 | alg::MLKEM512 | alg::MLKEM1024 => mlkem::SEED_BYTES,
        _ => 0,
    }
}
pub fn rsa(a: u8) -> bool {
    matches!(a, alg::RSA2048..=alg::RSA4096)
}
pub fn edwards(a: u8) -> bool {
    matches!(a, alg::ED25519 | alg::ED448)
}
pub fn montgomery(a: u8) -> bool {
    matches!(a, alg::X25519 | alg::X448)
}
