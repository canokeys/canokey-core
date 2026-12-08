// SPDX-License-Identifier: Apache-2.0
//! COSE algorithm identifiers, key labels and curve identifiers.
pub const ES256: i32 = -7;
pub const ES384: i32 = -35;
// RFC 9864 identifiers bind the curve as well as the signing algorithm.
pub const ESP256: i32 = -9;
pub const ESP384: i32 = -51;
pub const ED25519: i32 = -19;
pub const ED448: i32 = -53;
pub const EDDSA: i32 = -8;
pub const MLDSA65: i32 = canokey_platform_api::mldsa::DSA65.cose;
pub const MLDSA44: i32 = canokey_platform_api::mldsa::DSA44.cose;
pub const MLDSA87: i32 = canokey_platform_api::mldsa::DSA87.cose;
pub const CRV: i8 = -1;
pub const X: i8 = -2;
pub const Y: i8 = -3;
pub const P256: i8 = 1;
pub const P384: i8 = 2;
pub const KTY: u8 = 0x01;
pub const ALG: u8 = 0x03;
pub const OKP: u8 = 0x01;
pub const EC2: u8 = 0x02;
pub const AKP: u8 = 0x07;
pub const ED25519_CURVE: u8 = 0x06;
pub const ED448_CURVE: u8 = 0x07;
