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
pub const HANDLE_TRANSCRIPT_MAX_BYTES: usize = 1 + TAG_OFFSET + RP_HASH_BYTES + SM2_SETTINGS_BYTES;
pub const EXTENSION_TRANSCRIPT_BYTES: usize = 1 + ID_BYTES + RP_HASH_BYTES;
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
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum HandleDomain {
    Tag = 0x00,
    Seed = 0x01,
}
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum ExtensionDomain {
    LargeBlobKey = 0x02,
    HmacSecretWithoutUv = 0x03,
    HmacSecretWithUv = 0x04,
}

/// HMAC-SHA-256 over exactly the supplied transcript. The capability is
/// synchronous, cannot retain key/input/output borrows, and owns primitive
/// scratch cleanup. The product owns output/root erasure and failure policy.
pub trait Mac {
    type Error;
    fn hmac_sha256(
        &mut self,
        root: &[u8; KEY_BYTES],
        transcript: &Transcript<'_>,
        out: &mut [u8; KEY_BYTES],
    ) -> Result<(), Self::Error>;
}

/// Borrowed domain || ID prefix/full ID || RP hash || optional SM2 settings.
/// Handle tags/seeds use the first 18 ID bytes. Extensions use all 34 bytes
/// and never append SM2 settings. These are storage/key derivation transcripts,
/// not a CTAP wire message, transaction marker or local integrity checksum.
pub struct Transcript<'a> {
    domain: u8,
    id: &'a [u8],
    rp: &'a [u8; RP_HASH_BYTES],
    settings: &'a [u8],
}
impl Transcript<'_> {
    /// Stream into a software MAC without materializing another input buffer.
    pub fn for_each_part(&self, mut append: impl FnMut(&[u8])) {
        append(core::slice::from_ref(&self.domain));
        append(self.id);
        append(self.rp);
        append(self.settings);
    }
    /// Native contiguous-input MACs lend their existing bounded message buffer.
    /// Insufficient space fails before changing any output bytes.
    pub fn copy_to(&self, out: &mut [u8]) -> Option<usize> {
        let length = 1 + self.id.len() + self.rp.len() + self.settings.len();
        if out.len() < length {
            return None;
        }
        let mut offset = 0;
        self.for_each_part(|part| {
            out[offset..offset + part.len()].copy_from_slice(part);
            offset += part.len();
        });
        Some(length)
    }
}

/// The product supplies SM2 settings only for an admitted SM2 handle, preserving
/// its algorithm/setting policy. Opening authenticates the tag before deriving a seed.
pub fn derive_handle<M: Mac>(
    root: &[u8; KEY_BYTES],
    id: &Id,
    rp: &[u8; RP_HASH_BYTES],
    domain: HandleDomain,
    sm2_settings: Option<&[u8; SM2_SETTINGS_BYTES]>,
    out: &mut [u8; KEY_BYTES],
    mac: &mut M,
) -> Result<(), M::Error> {
    mac.hmac_sha256(root, &handle_transcript(id, rp, domain, sm2_settings), out)
}
/// Domain-separated credential handle input, shared by both seed widths.
pub fn handle_transcript<'a>(
    id: &'a Id,
    rp: &'a [u8; RP_HASH_BYTES],
    domain: HandleDomain,
    sm2_settings: Option<&'a [u8; SM2_SETTINGS_BYTES]>,
) -> Transcript<'a> {
    Transcript {
        domain: domain as u8,
        id: &id[..TAG_OFFSET],
        rp,
        settings: sm2_settings.map_or(&[][..], |settings| settings.as_slice()),
    }
}

pub fn derive_extension<M: Mac>(
    root: &[u8; KEY_BYTES],
    id: &Id,
    rp: &[u8; RP_HASH_BYTES],
    domain: ExtensionDomain,
    out: &mut [u8; KEY_BYTES],
    mac: &mut M,
) -> Result<(), M::Error> {
    let transcript = Transcript {
        domain: domain as u8,
        id,
        rp,
        settings: &[],
    };
    mac.hmac_sha256(root, &transcript, out)
}

/// Synchronous candidate preparation and acceptance. The product owns root/key
/// storage, error cleanup and scratch; only a fresh nonce is drawn on rejection.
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
