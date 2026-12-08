// SPDX-License-Identifier: Apache-2.0
//! Shared CTAP response schemas. Fixed tokens are encoded on the build host.
use super::settings::Sm2;
use super::wire::cose;
#[cfg(test)]
use super::{credential, resident};
use crate::platform_api::alg;
#[cfg(test)]
use canokey_ctap::response::encoding::mldsa_public_header;
use canokey_protocol::cbor::{EncodeError, Encoder};

use canokey_ctap::response::encoding as shared;
#[cfg(test)]
use canokey_ctap::response::encoding::{ATTESTATION, CERTIFICATE, MAKE_HEADER, descriptor};
pub(super) use canokey_ctap::response::encoding::{management_header, management_tail, user};
/// Fixed P-256 agreement response, including the CTAP status byte.
/// Typed capacities make the coordinate sizes and final offsets static.
pub(super) fn key_agreement(
    output: &mut [u8; crate::runtime::workspace::OUTPUT_BYTES],
    public: &[u8; 64],
) -> usize {
    output[0] = 0x00;
    let mut offset = 1;
    canokey_ctap::client_pin::response::key_agreement(public, |fragment| {
        output[offset..offset + fragment.len()].copy_from_slice(fragment);
        offset += fragment.len();
        Ok::<(), core::convert::Infallible>(())
    })
    .unwrap();
    offset
}

pub(super) fn public_key(
    e: &mut Encoder<&mut [u8]>,
    algorithm: u8,
    cose_algorithm: i32,
    sm2: Sm2,
    public: &[u8],
) -> Result<(), EncodeError> {
    if crate::platform_api::mldsa::parameters(algorithm).is_some() {
        e.encoded(shared::mldsa_header(algorithm)?).bytes(public);
    } else if matches!(algorithm, alg::ED25519 | alg::ED448) {
        return shared::edwards(e, cose_algorithm, public);
    } else {
        return shared::ec2(
            e,
            cose_algorithm,
            if algorithm == alg::SM2 {
                sm2.curve
            } else if algorithm == alg::P384 {
                i32::from(cose::P384)
            } else {
                i32::from(cose::P256)
            },
            public,
        );
    }
    e.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(expected: &[u8], encode: impl Fn(&mut Encoder<&mut [u8]>) -> Result<(), EncodeError>) {
        let mut output = [0xa5; 2048];
        let mut e = Encoder::new(&mut output[..expected.len()]);
        encode(&mut e).unwrap();
        assert!(e.writer().is_empty());
        assert_eq!(&output[..expected.len()], expected);
        for size in 0..expected.len() {
            output.fill(0xa5);
            let mut e = Encoder::new(&mut output[1..1 + size]);
            assert_eq!(encode(&mut e), Err(EncodeError));
            assert_eq!(output[0], 0xa5);
            assert!(output[1 + size..].iter().all(|b| *b == 0xa5));
        }
    }

    #[test]
    fn public_key_schemas_preserve_dynamic_identifiers_and_bounds() {
        let public = [0x5a; 1952];
        use credential::Scheme;
        for (scheme, expected_algorithm) in [
            (Scheme::P256, -7),
            (Scheme::Ed25519, -8),
            (Scheme::Ed448, -53),
            (Scheme::Sm2, 0),
            (Scheme::MlDsa65, -49),
            (Scheme::MlDsa44, -48),
            (Scheme::P384, -35),
            (Scheme::Esp256, -9),
            (Scheme::Esp384, -51),
            (Scheme::Ed25519Explicit, -19),
        ] {
            let algorithm = credential::native_algorithm(scheme);
            for value in [
                i32::MIN,
                -65537,
                -257,
                -25,
                -24,
                0,
                23,
                24,
                256,
                65536,
                i32::MAX,
            ] {
                let sm2 = Sm2 {
                    curve: value,
                    algorithm: value,
                };
                let n = credential::public_length(algorithm);
                let mut id = [0; credential::ID_BYTES];
                id[canokey_ctap::credential::ALGORITHM_OFFSET] = scheme as u8;
                let cose_algorithm = credential::cose_algorithm(&id, value).unwrap();
                if matches!(algorithm, alg::ED25519 | alg::ED448) {
                    let mut output = [0; 80];
                    let mut e = Encoder::new(&mut output[..]);
                    assert_eq!(
                        public_key(&mut e, algorithm, cose_algorithm, sm2, &public[..n - 1]),
                        Err(EncodeError)
                    );
                }
                let mut expected = [0; 2048];
                let mut e = Encoder::new(&mut expected[..]);
                reference_public_key(
                    &mut e,
                    algorithm,
                    if scheme == Scheme::Sm2 {
                        value
                    } else {
                        expected_algorithm
                    },
                    sm2,
                    &public[..n],
                )
                .unwrap();
                let used = 2048 - e.writer().len();
                check(&expected[..used], |e| {
                    public_key(e, algorithm, cose_algorithm, sm2, &public[..n])
                });
            }
        }
    }

    #[test]
    fn descriptor_and_user_preserve_wire_order_and_privacy() {
        check(b"\xa2\x62id\x42AB\x64type\x6apublic-key", |e| {
            descriptor(e, b"AB")
        });
        let entry = resident::Entry {
            id: &[0; credential::ID_BYTES],
            rp_hash: &[0; 32],
            rp: "example.org",
            user: b"AB",
            name: "Alice",
            display: "A",
            blob: b"",
        };
        check(b"\xa1\x62id\x42AB", |e| user(e, &entry, false));
        check(
            b"\xa3\x62id\x42AB\x64name\x65Alice\x6bdisplayName\x61A",
            |e| user(e, &entry, true),
        );
        let entry = resident::Entry { name: "", ..entry };
        check(b"\xa2\x62id\x42AB\x6bdisplayName\x61A", |e| {
            user(e, &entry, true)
        });
        let entry = resident::Entry {
            name: "Alice",
            display: "",
            ..entry
        };
        check(b"\xa2\x62id\x42AB\x64name\x65Alice", |e| {
            user(e, &entry, true)
        });
        let entry = resident::Entry { name: "", ..entry };
        check(b"\xa1\x62id\x42AB", |e| user(e, &entry, true));
        let entry = resident::Entry {
            name: "é",
            display: "🔑",
            ..entry
        };
        check(
            b"\xa3\x62id\x42AB\x64name\x62\xc3\xa9\x6bdisplayName\x64\xf0\x9f\x94\x91",
            |e| user(e, &entry, true),
        );
    }

    #[test]
    fn management_envelope_preserves_optional_fields_and_bounds() {
        for flags in 0..=u8::MAX {
            let mut id = [0x5a; credential::ID_BYTES];
            id[1] = flags;
            let entry = resident::Entry {
                id: &id,
                rp_hash: &[0; 32],
                rp: "example.org",
                user: b"AB",
                name: "Alice",
                display: "A",
                blob: b"",
            };
            for total in [None, Some(0), Some(23), Some(24), Some(100)] {
                for blob_key in [None, Some(&[0x42; 32][..])] {
                    let mut expected = [0; 256];
                    let mut e = Encoder::new(&mut expected[..]);
                    // Previous schema, encoded independently of the shared helpers.
                    e.map(5 + u64::from(total.is_some()) + u64::from(blob_key.is_some()))
                        .u8(6)
                        .map(3)
                        .str("id")
                        .bytes(b"AB")
                        .str("name")
                        .str("Alice")
                        .str("displayName")
                        .str("A")
                        .u8(7)
                        .map(2)
                        .str("id")
                        .bytes(&id)
                        .str("type")
                        .str("public-key")
                        .finish()
                        .unwrap();
                    // Key 8 is the insertion point for either COSE representation.
                    let boundary = 256 - e.writer().len();
                    if let Some(total) = total {
                        e.u8(9).u8(total).finish().unwrap();
                    }
                    e.u8(10).u8(flags & 3).finish().unwrap();
                    if let Some(key) = blob_key {
                        e.u8(11).bytes(key).finish().unwrap();
                    }
                    e.u8(12)
                        .bool(flags & credential::THIRD_PARTY_PAYMENT != 0)
                        .finish()
                        .unwrap();
                    let used = 256 - e.writer().len();
                    check(&expected[..used], |e| {
                        let capacity = e.writer().len();
                        management_header(e, &entry, total.is_some(), blob_key.is_some())?;
                        assert_eq!(capacity - e.writer().len(), boundary);
                        management_tail(e, &id, total, blob_key)
                    });
                }
            }
        }
    }

    #[test]
    fn attestation_fragments_preserve_wire_tokens_and_bounds() {
        for (tokens, expected) in [
            (MAKE_HEADER, &b"\xa3\x01\x66packed\x02"[..]),
            (shared::SELF_ATTESTATION, &b"\xa2\x63alg"[..]),
            (ATTESTATION, &b"\xa3\x63alg\x38\x22\x63sig"[..]),
            (CERTIFICATE, &b"\x63x5c\x81"[..]),
        ] {
            check(expected, |e| e.encoded(tokens).finish());
        }
    }

    #[test]
    fn streamed_public_and_agreement_headers_match_cose() {
        check(b"\xa3\x01\x07\x03\x38\x30\x20\x59\x07\xa0", |e| {
            mldsa_public_header(e, alg::MLDSA65)
        });
        check(b"\xa3\x01\x07\x03\x38\x2f\x20\x59\x05\x20", |e| {
            mldsa_public_header(e, alg::MLDSA44)
        });
        let mut expected = [0; 80];
        let prefix = b"\xa1\x01\xa5\x01\x02\x03\x38\x18\x20\x01\x21\x58\x20";
        expected[..prefix.len()].copy_from_slice(prefix);
        expected[prefix.len()..prefix.len() + 32].fill(0x5a);
        expected[prefix.len() + 32..prefix.len() + 35].copy_from_slice(b"\x22\x58\x20");
        expected[prefix.len() + 35..].fill(0x5a);
        let mut actual = [0xa5; crate::runtime::workspace::OUTPUT_BYTES];
        let mut public = [0x5a; 64];
        public[32..].fill(0xa6);
        expected[prefix.len() + 35..].fill(0xa6);
        let n = key_agreement(&mut actual, &public);
        assert_eq!(actual[0], 0);
        assert_eq!(&actual[1..n], &expected);
        assert!(actual[n..].iter().all(|&b| b == 0xa5));
    }
    fn reference_public_key(
        e: &mut Encoder<&mut [u8]>,
        algorithm: u8,
        cose_algorithm: i32,
        sm2: Sm2,
        public: &[u8],
    ) -> Result<(), canokey_protocol::cbor::EncodeError> {
        if matches!(algorithm, alg::MLDSA65 | alg::MLDSA44) {
            e.map(3)
                .u8(1)
                .u8(7)
                .u8(3)
                .i8(if algorithm == alg::MLDSA44 { -48 } else { -49 })
                .i8(-1)
                .bytes(public);
        } else if !matches!(algorithm, alg::ED25519 | alg::ED448) {
            let width = public.len() / 2;
            e.map(5)
                .u8(1)
                .u8(2)
                .u8(3)
                .i32(cose_algorithm)
                .i8(-1)
                .i32(match algorithm {
                    alg::SM2 => sm2.curve,
                    alg::P384 => 2,
                    _ => 1,
                })
                .i8(-2)
                .bytes(&public[..width])
                .i8(-3)
                .bytes(&public[width..]);
        } else {
            e.map(4)
                .u8(1)
                .u8(1)
                .u8(3)
                .i32(cose_algorithm)
                .i8(-1)
                .u8(if algorithm == alg::ED448 { 7 } else { 6 })
                .i8(-2)
                .bytes(public);
        }
        e.finish()
    }
}
