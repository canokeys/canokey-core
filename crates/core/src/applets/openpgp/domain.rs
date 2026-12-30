// SPDX-License-Identifier: Apache-2.0
//! OpenPGP key roles and algorithm attributes; no transport or platform calls.
use super::wire::reference;
use crate::{mechanisms::key_algorithm, platform_api::alg};
// Largest current attribute is X25519 (11 bytes); capacity 12 leaves one spare.
pub const ATTRIBUTE_BYTES: usize = 12;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Algorithm(pub u8);
impl Algorithm {
    pub fn all() -> impl Iterator<Item = Self> {
        (alg::P256..=alg::P521)
            .chain([alg::ED448, alg::X448])
            .map(Self)
    }
    pub fn raw_point(self) -> bool {
        key_algorithm::edwards(self.0) || key_algorithm::montgomery(self.0)
    }
    pub fn rsa(self) -> bool {
        key_algorithm::rsa(self.0)
    }
    /// Active bytes in one private component: EC scalar/seed or RSA prime.
    #[inline(never)]
    pub fn private_component_bytes(self) -> usize {
        // Records naming an algorithm outside the OpenPGP set have no width.
        match self.0 {
            alg::P256..=alg::P521 | alg::ED448 | alg::X448 => key_algorithm::width(self.0),
            _ => 0,
        }
    }
    /// Raw public value bytes: RSA modulus, EC X||Y, or Ed/X25519 encoding.
    /// Excludes RSA exponent, SEC1 point prefix and TLV wrappers.
    pub fn public_value_bytes(self) -> usize {
        if self.raw_point() {
            self.private_component_bytes()
        } else {
            2 * self.private_component_bytes()
        }
    }
    // OpenPGP algorithm attributes: EC uses an algorithm byte followed by an
    // OID; RSA uses algorithm, modulus bits (u16 BE), exponent bits (u16 BE),
    // and import format. These bytes are independent of native platform_api::alg IDs.
    pub fn attrs(self, role: usize, out: &mut [u8; ATTRIBUTE_BYTES]) -> usize {
        let attr: &[u8] = match self.0 {
            alg::P256 => &[0x13, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07],
            alg::SECP256K1 => &[0x13, 0x2b, 0x81, 0x04, 0x00, 0x0a],
            alg::P384 => &[0x13, 0x2b, 0x81, 0x04, 0x00, 0x22],
            alg::P521 => &[0x13, 0x2b, 0x81, 0x04, 0x00, 0x23],
            alg::ED448 => &[0x16, 0x2b, 0x65, 0x71],
            alg::X448 => &[0x12, 0x2b, 0x65, 0x6f],
            alg::ED25519 => &[0x16, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01],
            alg::X25519 => &[
                0x12, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01,
            ],
            alg::RSA2048 => &[0x01, 0x08, 0x00, 0x00, 0x20, 0x02],
            alg::RSA3072 => &[0x01, 0x0c, 0x00, 0x00, 0x20, 0x02],
            alg::RSA4096 => &[0x01, 0x10, 0x00, 0x00, 0x20, 0x02],
            _ => return 0,
        };
        out[..attr.len()].copy_from_slice(attr);
        if role == key_role::DECIPHER
            && matches!(self.0, alg::P256 | alg::SECP256K1 | alg::P384 | alg::P521)
        {
            // DECIPHER uses ECDH(0x12), rather than the ECDSA(0x13) attribute.
            out[0] = 0x12;
        }
        attr.len()
    }
    pub fn allowed(self, role: usize) -> bool {
        let decipher = role == key_role::DECIPHER;
        if decipher {
            !key_algorithm::edwards(self.0)
        } else {
            !key_algorithm::montgomery(self.0)
        }
    }
    pub fn parse(bytes: &[u8], role: usize) -> Option<Self> {
        let mut attr = [0; ATTRIBUTE_BYTES];
        Self::all().find(|a| {
            a.allowed(role) && {
                let n = a.attrs(role, &mut attr);
                bytes == &attr[..n]
            }
        })
    }
}
pub fn role(reference: u8) -> Option<usize> {
    match reference {
        reference::SIGNATURE => Some(key_role::SIGNATURE),
        reference::DECIPHER => Some(key_role::DECIPHER),
        reference::AUTHENTICATION => Some(key_role::AUTHENTICATION),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Storage,
    NoSpace,
    Crypto,
    Data,
    Length,
    Blocked,
    Unauthorized,
    Missing,
    Presence,
    Retries(u8),
}

pub(super) mod key_role {
    pub const SIGNATURE: usize = 0;
    pub const DECIPHER: usize = 1;
    pub const AUTHENTICATION: usize = 2;
    pub const COUNT: usize = 3;
}
pub(super) mod grant {
    pub const SIGNATURE: u8 = 1;
    pub const OTHER: u8 = 2;
    pub const ADMIN: u8 = 4;
    pub const PW1: u8 = SIGNATURE | OTHER;
}
pub(super) mod touch_policy {
    pub const DISABLED: u8 = 0;
    pub const FIXED: u8 = 0x02;
    pub const MAX: u8 = if cfg!(feature = "touch") {
        FIXED
    } else {
        DISABLED
    };
    pub const BUTTON_INPUT: u8 = 0x20; // UIF input method: physical button.
}

#[test]
fn algorithm_shapes_cover_every_identifier() {
    for id in 0..=u8::MAX {
        // Component bytes, public bytes, RSA, raw point. SM2 and post-quantum
        // identifiers have no OpenPGP shape, so records naming them are rejected.
        let expected = match id {
            alg::P256 | alg::SECP256K1 => (32, 64, false, false),
            alg::P384 => (48, 96, false, false),
            alg::P521 => (66, 132, false, false),
            alg::RSA2048 => (128, 256, true, false),
            alg::RSA3072 => (192, 384, true, false),
            alg::RSA4096 => (256, 512, true, false),
            alg::ED25519 | alg::X25519 => (32, 32, false, true),
            alg::ED448 => (57, 57, false, true),
            alg::X448 => (56, 56, false, true),
            _ => (0, 0, false, false),
        };
        let a = Algorithm(id);
        assert_eq!(
            (
                a.private_component_bytes(),
                a.public_value_bytes(),
                a.rsa(),
                a.raw_point()
            ),
            expected,
            "algorithm {id}"
        );
    }
}
