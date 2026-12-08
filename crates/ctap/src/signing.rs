// SPDX-License-Identifier: Apache-2.0
//! Ordinary CTAP signatures over authenticatorData || clientDataHash. The
//! synchronous caller owns transcript, key, output and failure cleanup. PQ
//! streaming and product proofs use separate engines, not these algorithms.

pub const DIGEST_BYTES: usize = 32;
pub const RAW_SIGNATURE_BYTES: usize = 64;
pub(crate) const ES384_RAW_SIGNATURE_BYTES: usize = 96;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    Es256,
    Es384,
    Ed25519,
    Ed448,
    Sm2,
}

/// A signature can remain in an existing workspace or be an existing bounded
/// native return value. The engine never allocates transcript/signature backing.
pub trait Primitive {
    type Error;
    type Signature;
    fn digest(
        &mut self,
        algorithm: Algorithm,
        output: &mut [u8; DIGEST_BYTES],
    ) -> Result<(), Self::Error>;
    fn sign(&mut self, digest: Option<&[u8; DIGEST_BYTES]>)
    -> Result<Self::Signature, Self::Error>;
    fn length(&self, signature: &Self::Signature) -> usize;
    fn invalid_signature() -> Self::Error;
}

/// Wire conversion over the same primitive result; no output backing is owned.
pub trait Backend: Primitive {
    fn der(&mut self, signature: Self::Signature) -> Result<usize, Self::Error>;
    fn raw(&mut self, signature: Self::Signature) -> Result<usize, Self::Error>;
}

/// ES256 signs SHA-256; SM2 signs its ZA-prefixed digest; Ed25519 signs the
/// original message. The native ES384 operation hashes the message with SHA-384.
/// Validate the raw signature length before certificate response assembly.
/// Erasure and publication remain caller-owned.
#[inline(always)]
pub fn prepare<B: Primitive>(
    algorithm: Algorithm,
    backend: &mut B,
) -> Result<B::Signature, B::Error> {
    let mut digest = [0x00; DIGEST_BYTES];
    let prepared = match algorithm {
        Algorithm::Ed448 | Algorithm::Ed25519 | Algorithm::Es384 => None,
        Algorithm::Es256 | Algorithm::Sm2 => {
            backend.digest(algorithm, &mut digest)?;
            Some(&digest)
        }
    };
    let signature = backend.sign(prepared)?;
    let expected = if algorithm == Algorithm::Es384 {
        ES384_RAW_SIGNATURE_BYTES
    } else if algorithm == Algorithm::Ed448 {
        canokey_platform_api::curve448::SIGNATURE_BYTES
    } else {
        RAW_SIGNATURE_BYTES
    };
    if backend.length(&signature) != expected {
        return Err(B::invalid_signature());
    }
    Ok(signature)
}

/// Prepare and encode using the caller's existing output. ECDSA uses
/// ASN.1 DER; Ed25519/SM2 retain fixed-width r || s or native raw bytes.
#[inline(always)]
pub fn sign<B: Backend>(algorithm: Algorithm, mut backend: B) -> Result<usize, B::Error> {
    let signature = prepare(algorithm, &mut backend)?;
    match algorithm {
        Algorithm::Es256 | Algorithm::Es384 => backend.der(signature),
        Algorithm::Ed448 | Algorithm::Ed25519 | Algorithm::Sm2 => backend.raw(signature),
    }
}
