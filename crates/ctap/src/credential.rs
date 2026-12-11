// SPDX-License-Identifier: Apache-2.0
//! Authenticated credential ID layout and HMAC transcripts; no key storage.

use crate::response::encoding::cose;
pub use canokey_platform_api::curve448::ED448_BYTES as ED448_PUBLIC_BYTES;

/// Ed25519 public-key width from RFC 8032 section 5.1.5.
pub const ED25519_PUBLIC_BYTES: usize = 32;
pub const P256_COORDINATE_BYTES: usize = 32;
pub const P384_COORDINATE_BYTES: usize = 48;

pub const ALGORITHM_OFFSET: usize = 0;
pub const POLICY_OFFSET: usize = 1;
pub const NONCE_OFFSET: usize = 2;
pub const NONCE_BYTES: usize = 16;
pub const TAG_OFFSET: usize = NONCE_OFFSET + NONCE_BYTES;
pub const TAG_BYTES: usize = 16;
pub const ID_BYTES: usize = TAG_OFFSET + TAG_BYTES;
pub const KEY_BYTES: usize = 32;
pub const P384_SCALAR_BYTES: usize = 48;
pub const RP_HASH_BYTES: usize = 32;
pub const SM2_SETTINGS_BYTES: usize = 8;
const KDF_CONTEXT_BYTES: usize = ID_BYTES + RP_HASH_BYTES;
pub const KDF_INPUT_BYTES: usize = 4 + 1 + 1 + KDF_CONTEXT_BYTES + 4;
pub const RESIDENT: u8 = 0x04;
pub const CRED_PROTECT_MASK: u8 = 0x03;
pub const THIRD_PARTY_PAYMENT: u8 = 0x10;
pub type Id = [u8; ID_BYTES];

/// CanoKey credential ID byte 0, distinct from native algorithm IDs and COSE.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Scheme {
    P256 = 0x00,
    Ed25519 = 0x01,
    Sm2 = 0x02,
    MlDsa65 = 0x03,
    MlDsa44 = 0x04,
    P384 = 0x05,
    Ed448 = 0x06,
    MlDsa87 = 0x07,
    Esp256 = 0x08,
    Esp384 = 0x09,
    Ed25519Explicit = 0x0a,
}
// Each supported standard identifier fits one signed byte. SM2's identifier
// is provisioned separately and may use the entire signed 32-bit range.
const CONFIGURED_COSE: i8 = 0;
const COSE_ALGORITHMS: [i8; Scheme::Ed25519Explicit as usize + 1] = {
    const fn compact_cose(id: i32) -> i8 {
        assert!(id >= i8::MIN as i32 && id <= i8::MAX as i32 && id != CONFIGURED_COSE as i32);
        id as i8
    }
    let mut ids = [CONFIGURED_COSE; Scheme::Ed25519Explicit as usize + 1];
    ids[Scheme::P256 as usize] = compact_cose(cose::ES256);
    ids[Scheme::Ed25519 as usize] = compact_cose(cose::EDDSA);
    ids[Scheme::MlDsa65 as usize] = compact_cose(cose::MLDSA65);
    ids[Scheme::MlDsa44 as usize] = compact_cose(cose::MLDSA44);
    ids[Scheme::P384 as usize] = compact_cose(cose::ES384);
    ids[Scheme::Ed448 as usize] = compact_cose(cose::ED448);
    ids[Scheme::MlDsa87 as usize] = compact_cose(cose::MLDSA87);
    ids[Scheme::Esp256 as usize] = compact_cose(cose::ESP256);
    ids[Scheme::Esp384 as usize] = compact_cose(cose::ESP384);
    ids[Scheme::Ed25519Explicit as usize] = compact_cose(cose::ED25519);
    ids
};
impl Scheme {
    pub const fn fixed_cose(self) -> Option<i32> {
        let algorithm = COSE_ALGORITHMS[self as usize];
        if algorithm == CONFIGURED_COSE {
            None
        } else {
            Some(algorithm as i32)
        }
    }

    pub fn from_fixed_cose(algorithm: i32) -> Option<Self> {
        let algorithm = i8::try_from(algorithm).ok()?;
        if algorithm == CONFIGURED_COSE {
            return None;
        }
        let index = COSE_ALGORITHMS.iter().position(|&id| id == algorithm)?;
        Self::decode(index as u8)
    }

    pub fn decode(byte: u8) -> Option<Self> {
        match byte {
            0x00 => Some(Self::P256),
            0x01 => Some(Self::Ed25519),
            0x02 => Some(Self::Sm2),
            0x03 => Some(Self::MlDsa65),
            0x04 => Some(Self::MlDsa44),
            0x05 => Some(Self::P384),
            0x06 => Some(Self::Ed448),
            0x07 => Some(Self::MlDsa87),
            0x08 => Some(Self::Esp256),
            0x09 => Some(Self::Esp384),
            0x0a => Some(Self::Ed25519Explicit),
            _ => None,
        }
    }
}
/// SP 800-108r1-upd1 §4.1 Counter Mode labels for the CTAP master key.
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum KdfLabel {
    HandleMacKey = 0x00,
    SigningSeed = 0x01,
    HmacSecretWithoutUv = 0x03,
    HmacSecretWithUv = 0x04,
}

/// Handle MAC and signing context, in byte order: scheme, policy, nonce,
/// RP hash, and (for SM2 only) the eight provisioned setting bytes.
pub fn handle_context(
    id: &Id,
    rp: &[u8; RP_HASH_BYTES],
    sm2: Option<&[u8; SM2_SETTINGS_BYTES]>,
    out: &mut [u8],
) -> usize {
    let rp_end = TAG_OFFSET + RP_HASH_BYTES;
    out[..TAG_OFFSET].copy_from_slice(&id[..TAG_OFFSET]);
    out[TAG_OFFSET..rp_end].copy_from_slice(rp);
    if let Some(settings) = sm2 {
        out[rp_end..rp_end + SM2_SETTINGS_BYTES].copy_from_slice(settings);
        rp_end + SM2_SETTINGS_BYTES
    } else {
        rp_end
    }
}

/// Single-block Counter Mode input: BE32(1) || label || 0x00 || context
/// || BE32(L). L is the number of output bits. Callers select a PRF with
/// at least L output bits and retain the leftmost L bits.
#[inline(always)]
pub fn counter_input(
    label: KdfLabel,
    output_bytes: usize,
    context: impl FnOnce(&mut [u8]) -> usize,
    out: &mut [u8; KDF_INPUT_BYTES],
) -> &[u8] {
    const FIRST_BLOCK: [u8; 4] = 1u32.to_be_bytes();
    out[..4].copy_from_slice(&FIRST_BLOCK);
    out[4] = label as u8;
    out[5] = 0x00;
    let length_at = 6 + context(&mut out[6..6 + KDF_CONTEXT_BYTES]);
    let end = length_at + 4;
    out[length_at..end].copy_from_slice(&((output_bytes as u32) * 8).to_be_bytes());
    &out[..end]
}

pub trait Creation {
    type Error;
    type Credential;
    fn random_nonce(&mut self, nonce: &mut [u8]) -> Result<(), Self::Error>;
    fn prepare(&mut self, id: &Id) -> Result<[u8; KEY_BYTES], Self::Error>;
    fn clear_tag(&mut self, tag: &mut [u8; KEY_BYTES]);
    fn accept(&mut self, id: &Id) -> Option<Self::Credential>;
}

/// Authenticate a handle before deriving its signing seed. `tag` must not
/// derive or retain a signing seed; `equal` must compare in constant time.
/// `accept` derives and validates the seed only after a matching tag. Products
/// own root/key storage and erase it on every failed or rejected operation;
/// tag-primitive errors own their cleanup before returning.
pub trait Opening {
    type Error;
    type Credential;
    fn tag(&mut self, id: &Id) -> Result<[u8; KEY_BYTES], Self::Error>;
    fn equal(&self, expected: &[u8], computed: &[u8]) -> bool;
    fn clear_tag(&mut self, tag: &mut [u8; KEY_BYTES]);
    fn reject(&mut self);
    fn accept(&mut self, id: &Id) -> Result<Option<Self::Credential>, Self::Error>;
}

pub fn create<C: Creation>(
    scheme: Scheme,
    flags: u8,
    backend: &mut C,
) -> Result<C::Credential, C::Error> {
    let mut id = [0x00; ID_BYTES];
    id[ALGORITHM_OFFSET] = scheme as u8;
    id[POLICY_OFFSET] = flags;
    loop {
        backend.random_nonce(&mut id[NONCE_OFFSET..TAG_OFFSET])?;
        let mut tag = backend.prepare(&id)?;
        id[TAG_OFFSET..].copy_from_slice(&tag[..TAG_BYTES]);
        backend.clear_tag(&mut tag);
        if let Some(credential) = backend.accept(&id) {
            return Ok(credential);
        }
    }
}
pub fn open<O: Opening>(id: &Id, backend: &mut O) -> Result<Option<O::Credential>, O::Error> {
    let mut tag = backend.tag(id)?;
    let valid = backend.equal(&id[TAG_OFFSET..], &tag[..TAG_BYTES]);
    backend.clear_tag(&mut tag);
    if !valid {
        backend.reject();
        return Ok(None);
    }
    backend.accept(id)
}

/// SEC 2 secp256r1 order n in big endian. SM2 additionally excludes n-1 because
/// signing requires the inverse of 1+d. Non-scalar seed schemes admit all bytes.
/// This preserves the products' existing rejection comparison, not reduction.
pub fn valid_signing_seed(scheme: Scheme, seed: &[u8]) -> bool {
    const P256_ORDER: [u8; KEY_BYTES] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63,
        0x25, 0x51,
    ];
    const SM2_LIMIT: [u8; KEY_BYTES] = [
        0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x72, 0x03, 0xdf, 0x6b, 0x21, 0xc6, 0x05, 0x2b, 0x53, 0xbb, 0xf4, 0x09, 0x39, 0xd5,
        0x41, 0x22,
    ];
    // SEC 2 secp384r1 order n, in big-endian byte order.
    const P384_ORDER: [u8; P384_SCALAR_BYTES] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37,
        0x2d, 0xdf, 0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc,
        0xc5, 0x29, 0x73,
    ];
    let limit: &[u8] = match scheme {
        Scheme::P384 | Scheme::Esp384 => &P384_ORDER,
        Scheme::P256 | Scheme::Esp256 => &P256_ORDER,
        Scheme::Sm2 => &SM2_LIMIT,
        Scheme::Ed448 => return seed.len() == canokey_platform_api::curve448::ED448_BYTES,
        Scheme::Ed25519
        | Scheme::Ed25519Explicit
        | Scheme::MlDsa65
        | Scheme::MlDsa44
        | Scheme::MlDsa87 => return true,
    };
    seed.len() == limit.len() && seed.iter().any(|byte| *byte != 0x00) && seed < limit
}
