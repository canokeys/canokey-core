// SPDX-License-Identifier: Apache-2.0
#[derive(Clone, Copy, Debug)]
pub enum CryptoError {
    Failure,
    InvalidPadding,
}
/// Key primitive operations. The values are a stable byte ABI: platform-api
/// codegen emits them as `ck_key_operation` in platform_abi.h for the C crypto
/// fixtures, and stack-report diagnostics print them as `op=`. They stay with
/// the trait so one generator owns every C projection of these contracts.
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum KeyOperation {
    Generate = 0,
    Validate = 1,
    Public = 2,
    RsaPkcs1Sign = 3,
    RsaPkcs1Decipher = 4,
    Agree = 5,
    EcSign = 6,
    RsaRaw = 7,
    Sm2Exchange = 8,
    /// SM3(ZA || message), with the standard SM2 identity.
    Sm2MessageDigest = 9,
    /// ES384 signs the SHA-384 digest of the supplied message.
    EcSignSha384 = 10,
    /// Generate key material and return its public encoding as in Public.
    GeneratePublic = 11,
}

/// Streamed primitive steps; emitted as `ck_stream_operation` in platform_abi.h
/// for the C crypto fixtures (see [`KeyOperation`]).
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum StreamOperation {
    PublicInit = 0,
    Read = 1,
    SignInit = 2,
    SignUpdate = 3,
    SignFinal = 4,
    Abort = 5,
    DecapsulateInit = 6,
    DecapsulateUpdate = 7,
    DecapsulateFinal = 8,
    Sm2Identity = 9,
    /// Prepare an ML-DSA key for PIV. SignUpdate first supplies the context
    /// length byte, or MldsaMuUpdate supplies the external representative.
    MldsaSignInit = 10,
    /// Append to the 64-byte external message representative.
    MldsaMuUpdate = 11,
}

#[cfg(any(feature = "piv", feature = "ctap"))]
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum DigestOperation {
    Init = 0,
    Update = 1,
    Final = 2,
    /// Release and erase either SHA-256 or SHA-384 state.
    Abort = 3,
    Sha384Init = 4,
    Sha384Update = 5,
    Sha384Final = 6,
}

/// Opaque native primitive state in the sole session workspace; never persisted.
#[cfg(any(feature = "piv", feature = "ctap"))]
#[repr(C, align(8))]
pub struct CryptoScratch {
    bytes: [u8; CRYPTO_SCRATCH_BYTES],
}
#[cfg(any(feature = "piv", feature = "ctap"))]
impl CryptoScratch {
    pub const fn new() -> Self {
        Self {
            bytes: [0; CRYPTO_SCRATCH_BYTES],
        }
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..STREAM_DATA_BYTES]
    }

    /// Reuse the byte storage after the backend has closed its active stream.
    /// Clear the native stream state before returning writable bytes.
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        let (data, state) = self.bytes.split_at_mut(STREAM_DATA_BYTES);
        state.fill(0);
        data
    }

    /// Native storage, including the stream state. The backend is responsible
    /// for keeping the state and selected primitive's data consistent.
    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.bytes.as_mut_ptr()
    }
}
#[cfg(any(feature = "piv", feature = "ctap"))]
#[repr(C, align(8))]
pub struct HashState {
    pub bytes: [u8; HASH_STATE_BYTES],
}
#[cfg(any(feature = "piv", feature = "ctap"))]
impl Default for CryptoScratch {
    fn default() -> Self {
        Self::new()
    }
}
/// Primitive operations only: authorization, padding selection and APDU policy
/// are decided by the caller. Persistence is explicitly encoded; the borrowed material has a checked native ABI.
/// Methods have no default bodies, so a backend that lacks a method its
/// enabled applets use fails to build. Test doubles that do not support a
/// method say so with [`unsupported_crypto!`](crate::unsupported_crypto).
pub trait Crypto {
    #[cfg(feature = "ctap")]
    fn p384_sign(
        &mut self,
        scalar: &[u8; 48],
        digest: &[u8; 48],
        out: &mut [u8; 96],
    ) -> Result<(), CryptoError>;

    #[cfg(feature = "ctap")]
    fn sha256(&mut self, input: &[u8], out: &mut [u8; 32]) -> Result<(), CryptoError>;
    #[cfg(feature = "ctap")]
    fn aes256_cbc(
        &mut self,
        encrypt: bool,
        key: &[u8; 32],
        iv: &[u8; 16],
        data: &mut [u8],
    ) -> Result<(), CryptoError>;

    #[cfg(any(feature = "piv", feature = "ctap"))]
    fn digest(
        &mut self,
        op: DigestOperation,
        state: &mut HashState,
        input: &[u8],
        out: &mut [u8],
    ) -> Result<(), CryptoError>;
    #[cfg(any(feature = "piv", feature = "ctap"))]
    fn stream(
        &mut self,
        operation: StreamOperation,
        algorithm: u8,
        scratch: &mut CryptoScratch,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError>;

    /// Rewind a fully read ML-DSA public key retained in session RAM.
    /// Returning true guarantees that the primitive no longer owns hardware.
    #[cfg(feature = "ctap")]
    fn rewind_public(&mut self, scratch: &mut CryptoScratch) -> bool;

    #[cfg(feature = "piv")]
    fn aes192(
        &mut self,
        key: &[u8; 24],
        input: &[u8; 16],
        out: &mut [u8; 16],
    ) -> Result<(), CryptoError>;

    #[cfg(any(feature = "openpgp", feature = "piv", feature = "ctap"))]
    fn key_operation(
        &mut self,
        op: KeyOperation,
        algorithm: u8,
        material: &mut KeyMaterial,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError>;
    fn mac(
        &mut self,
        algorithm: u8,
        key: &[u8],
        input: &[u8],
        output: &mut [u8; 64],
    ) -> Result<(), CryptoError>;
    fn random(&mut self, output: &mut [u8]) -> Result<(), CryptoError>;
    /// PASS requires a fixed-key provider at composition time.
    #[cfg(feature = "pass")]
    fn hmac_sha1(&mut self, key: &[u8; 20], input: &[u8], output: &mut [u8; 20]);
}
/// Audited platform erasure, separate from crypto and storage mutable borrows.
pub trait Memory {
    fn wipe(&self, bytes: &mut [u8]);
}

/// Borrowed native crypto ABI view, never serialized as a native struct.
/// `bytes` holds e[4], p/q/dp/dq/qinv[256] for RSA, or the native ECC private[66]/public[132] view. ECC signing may
/// borrow the remaining bytes as primitive scratch; storage encodes only the
/// actual private scalar.
/// The first four bytes are ephemeral native-endian ABI metadata. Keeping this
/// view in the session workspace avoids a second 1288-byte RSA stack copy.
#[repr(C, align(4))]
pub struct KeyMaterial {
    pub bits: u16,
    pub reserved: u16,
    pub bytes: [u8; key_layout::SIZE],
}
impl KeyMaterial {
    pub const fn new() -> Self {
        Self {
            bits: 0,
            reserved: 0,
            bytes: [0; key_layout::SIZE],
        }
    }
}
impl Default for KeyMaterial {
    fn default() -> Self {
        Self::new()
    }
}

/// Byte offsets in the fixed SM2 key-exchange input packet. Bytes 0..32 hold our ephemeral scalar;
/// each peer point is 64 raw X||Y bytes (no 04 prefix). Each ID occupies a
/// one-byte length plus 32-byte capacity. ROLE selects initiator/responder;
/// OUTPUT_LENGTH is the requested shared-key byte count (1..128).
pub mod sm2_packet {
    pub const PEER_STATIC: usize = 32;
    pub const PEER_EPHEMERAL: usize = 96;
    pub const OWN_ID: usize = 160;
    pub const PEER_ID: usize = 193;
    pub const ROLE: usize = 226;
    pub const OUTPUT_LENGTH: usize = 227;
    pub const SIZE: usize = 228;
}

/// Raw point, private key and signature encodings from RFC 7748 and RFC 8032.
pub mod curve448 {
    pub const X448_BYTES: usize = 56;
    pub const ED448_BYTES: usize = 57;
    pub const SIGNATURE_BYTES: usize = 2 * ED448_BYTES;
}

/// Core algorithm IDs used in persistent key records and platform requests.
pub mod alg {
    pub const P256: u8 = 0;
    pub const SECP256K1: u8 = 1;
    pub const P384: u8 = 2;
    pub const ED25519: u8 = 3;
    pub const X25519: u8 = 4;
    pub const RSA2048: u8 = 5;
    pub const RSA3072: u8 = 6;
    pub const RSA4096: u8 = 7;
    pub const P521: u8 = 8;
    pub const SM2: u8 = 9;
    pub const MLKEM768: u8 = 10;
    pub const MLDSA65: u8 = 11;
    pub const MLKEM512: u8 = 12;
    pub const MLDSA44: u8 = 13;
    pub const ED448: u8 = 14;
    pub const X448: u8 = 15;
    pub const MLDSA87: u8 = 16;
    pub const MLKEM1024: u8 = 17;
}

/// Offsets within KeyMaterial.bytes (after the native bits/reserved words).
/// C verifies the corresponding rsa_key_t/ecc_key_t offsets in key_crypto.c.
/// RSA slots hold big-endian e, p, q, dp=d mod (p-1), dq=d mod (q-1), and
/// qinv=q^-1 mod p. Here "limb" means one whole 256-byte CRT component slot,
/// not a machine-word arithmetic limb. ECC overlays the same reservation with
/// a private scalar and public coordinates; 66 bytes accommodates P-521.
/// These native workspace slots are not the compact persisted key encoding.
pub mod key_layout {
    pub const EXPONENT_BYTES: usize = 4;
    pub const RSA_LIMB_BYTES: usize = 256;
    pub const RSA_LIMBS: usize = 5;
    pub const EXPONENT: usize = 0;
    pub const P: usize = EXPONENT_BYTES;
    pub const Q: usize = P + RSA_LIMB_BYTES;
    pub const DP: usize = Q + RSA_LIMB_BYTES;
    pub const DQ: usize = DP + RSA_LIMB_BYTES;
    pub const QINV: usize = DQ + RSA_LIMB_BYTES;
    pub const SIZE: usize = QINV + RSA_LIMB_BYTES;
    pub const ECC_PRIVATE_BYTES: usize = 66;
    pub const ECC_PUBLIC: usize = ECC_PRIVATE_BYTES;
    pub const ECC_PUBLIC_BYTES: usize = 2 * ECC_PRIVATE_BYTES;
    pub const RSA_PUBLIC_EXPONENT: [u8; EXPONENT_BYTES] = [0x00, 0x01, 0x00, 0x01];
}
/// Encoded elliptic-curve point prefix, independent of applet wire tags.
pub const EC_POINT_UNCOMPRESSED: u8 = 4;

/// Workspace limits projected by platform-api codegen. Core allocates these
/// buffers in its session workspace, and the C facades check their layouts
/// against the generated platform_abi.h, so they stay with the trait rather
/// than with a backend.
pub const CRYPTO_SCRATCH_BYTES: usize = 2400;
// The native union occupies the aligned prefix. Rust owns the trailing state.
pub const STREAM_DATA_ALIGN: usize = 8;
pub const STREAM_DATA_BYTES: usize = CRYPTO_SCRATCH_BYTES - 16;
pub const HASH_STATE_BYTES: usize = 256;
pub const RSA_OUTPUT_BYTES: usize = 512;
/// Parameter metadata shared by applet selection, encoding and stream bounds.
pub mod mldsa {
    /// Native signature output window shared by all parameter sets.
    pub const STAGE_BYTES: usize = 1888;
    /// FIPS 204 ML-DSA-87 splits t1 evenly, with rho in the first chunk.
    pub const PUBLIC87_CHUNK_BYTES: usize = (DSA87.public_bytes + SEED_BYTES) / 2;
    pub const MU_BYTES: usize = 64;
    pub const SEED_BYTES: usize = 32;
    #[derive(Clone, Copy)]
    pub struct Parameters {
        pub algorithm: u8,
        pub cose: i32,
        pub public_bytes: usize,
        pub signature_bytes: usize,
    }
    pub const DSA65: Parameters = Parameters {
        algorithm: super::alg::MLDSA65,
        cose: -49,
        public_bytes: 1952,
        signature_bytes: 3309,
    };
    pub const DSA44: Parameters = Parameters {
        algorithm: super::alg::MLDSA44,
        cose: -48,
        public_bytes: 1312,
        signature_bytes: 2420,
    };
    /// FIPS 204 ML-DSA-87. Its public key exceeds the stream workspace, so
    /// backends emit it in two chunks.
    pub const DSA87: Parameters = Parameters {
        algorithm: super::alg::MLDSA87,
        cose: -50,
        public_bytes: 2592,
        signature_bytes: 4627,
    };
    pub const PARAMETER_SETS: [Parameters; 3] = [DSA65, DSA44, DSA87];
    /// Core algorithm for a COSE ML-DSA identifier. A literal match keeps the
    /// lookup inline at both CTAP call sites.
    pub const fn algorithm_from_cose(cose: i32) -> Option<u8> {
        match cose {
            -48 => Some(super::alg::MLDSA44),
            -49 => Some(super::alg::MLDSA65),
            -50 => Some(super::alg::MLDSA87),
            _ => None,
        }
    }
    const _: () = assert!(DSA44.cose == -48 && DSA65.cose == -49 && DSA87.cose == -50);
    pub const fn parameters(algorithm: u8) -> Option<Parameters> {
        match algorithm {
            super::alg::MLDSA65 => Some(DSA65),
            super::alg::MLDSA44 => Some(DSA44),
            super::alg::MLDSA87 => Some(DSA87),
            _ => None,
        }
    }
}
pub mod mlkem {
    pub const SEED_BYTES: usize = 64;
    pub const SHARED_KEY_BYTES: usize = 32;
    #[derive(Clone, Copy)]
    pub struct Parameters {
        pub public_bytes: usize,
        pub ciphertext_bytes: usize,
    }
    pub const KEM768: Parameters = Parameters {
        public_bytes: 1184,
        ciphertext_bytes: 1088,
    };
    pub const KEM512: Parameters = Parameters {
        public_bytes: 800,
        ciphertext_bytes: 768,
    };
    /// FIPS 203 ML-KEM-1024 sizes.
    pub const KEM1024: Parameters = Parameters {
        public_bytes: 1568,
        ciphertext_bytes: 1568,
    };
    pub const fn parameters(algorithm: u8) -> Option<Parameters> {
        match algorithm {
            super::alg::MLKEM768 => Some(KEM768),
            super::alg::MLKEM512 => Some(KEM512),
            super::alg::MLKEM1024 => Some(KEM1024),
            _ => None,
        }
    }
}
pub mod mlkem768 {
    pub const PUBLIC_BYTES: usize = super::mlkem::KEM768.public_bytes;
    pub const CIPHERTEXT_BYTES: usize = super::mlkem::KEM768.ciphertext_bytes;
    pub use super::mlkem::{SEED_BYTES, SHARED_KEY_BYTES};
}
pub mod mlkem512 {
    pub const PUBLIC_BYTES: usize = super::mlkem::KEM512.public_bytes;
    pub const CIPHERTEXT_BYTES: usize = super::mlkem::KEM512.ciphertext_bytes;
    pub use super::mlkem::{SEED_BYTES, SHARED_KEY_BYTES};
}
pub mod mldsa65 {
    pub const PUBLIC_BYTES: usize = super::mldsa::DSA65.public_bytes;
    pub const SIGNATURE_BYTES: usize = super::mldsa::DSA65.signature_bytes;
    pub use super::mldsa::SEED_BYTES;
}
pub mod mldsa44 {
    pub const PUBLIC_BYTES: usize = super::mldsa::DSA44.public_bytes;
    pub const SIGNATURE_BYTES: usize = super::mldsa::DSA44.signature_bytes;
    pub use super::mldsa::SEED_BYTES;
}
