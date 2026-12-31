// SPDX-License-Identifier: Apache-2.0
//! Provisioned SM2 COSE identifiers; products retain authorization and recovery.
use crate::{credential::Scheme, platform_api::Sm2Settings};
use canokey_platform_api::StorageError;

/// Persistent record: signed curve identifier, then signed algorithm identifier,
/// each a four-byte big-endian integer. This is the CanoKey provisioning ABI,
/// independent of the variable-length CBOR representation of COSE integers.
pub const RECORD_BYTES: usize = 8;
const IDENTIFIER_BYTES: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sm2 {
    pub curve: i32,
    pub algorithm: i32,
}
impl Sm2 {
    // The IANA COSE Elliptic Curves and Algorithms registries each reserve
    // integers strictly below -65536 for private use.
    pub const DEFAULT: Self = Self {
        curve: -65537,
        algorithm: -65537,
    };
    pub fn encode(self) -> [u8; RECORD_BYTES] {
        let mut wire = [0x00; RECORD_BYTES];
        wire[..IDENTIFIER_BYTES].copy_from_slice(&self.curve.to_be_bytes());
        wire[IDENTIFIER_BYTES..].copy_from_slice(&self.algorithm.to_be_bytes());
        wire
    }
    pub fn decode(wire: &[u8]) -> Option<Self> {
        if wire.len() != RECORD_BYTES {
            return None;
        }
        let value = Self {
            curve: i32::from_be_bytes(wire[..IDENTIFIER_BYTES].try_into().ok()?),
            algorithm: i32::from_be_bytes(wire[IDENTIFIER_BYTES..].try_into().ok()?),
        };
        // SM2 provisioning cannot use supported standard COSE identifiers.
        if matches!(value.curve, 0..=8 | 256..=259)
            || Scheme::from_fixed_cose(value.algorithm).is_some()
        {
            return None;
        }
        Some(value)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadError;

/// Missing configuration uses the provisioning default. I/O failures and
/// malformed/short records must not silently become an unconfigured device.
pub fn load(source: &mut impl Sm2Settings) -> Result<Sm2, ReadError> {
    let mut wire = [0x00; RECORD_BYTES];
    match source.load(&mut wire) {
        Err(StorageError::Missing) => Ok(Sm2::DEFAULT),
        Ok(RECORD_BYTES) => Sm2::decode(&wire).ok_or(ReadError),
        _ => Err(ReadError),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteError {
    Length,
    Invalid,
    Storage,
    NoSpace,
}

/// Validate before the first storage operation. The caller must already hold
/// provisioning authority; this capability cannot install a key or certificate.
pub fn save(wire: &[u8], target: &mut impl Sm2Settings) -> Result<(), WriteError> {
    if wire.len() != RECORD_BYTES {
        return Err(WriteError::Length);
    }
    Sm2::decode(wire).ok_or(WriteError::Invalid)?;
    target.replace(wire).map_err(|error| {
        if error == StorageError::NoSpace {
            WriteError::NoSpace
        } else {
            WriteError::Storage
        }
    })
}
