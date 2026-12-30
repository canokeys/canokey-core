// SPDX-License-Identifier: Apache-2.0
//! Public-key data object shared by PIV and OpenPGP: a template holding one
//! value object and, for RSA, the exponent object that follows the modulus.
use super::key_algorithm::{edwards, montgomery, rsa};
use crate::platform_api::{EC_POINT_UNCOMPRESSED, key_layout::EXPONENT_BYTES};
use canokey_protocol::{response::StatusWord as Sw, tlv::write_length};

/// Interindustry public-key template (ISO/IEC 7816-8).
pub const TEMPLATE: [u8; 2] = [0x7f, 0x49];
pub const MODULUS: u8 = 0x81;
pub const EXPONENT: u8 = 0x82;
pub const POINT: u8 = 0x86;
/// Tag, length and value of the RSA exponent object.
pub const EXPONENT_OBJECT_BYTES: usize = 2 + EXPONENT_BYTES;

/// Write a canonical BER header and return its length. A header that does not
/// fit is reported as PIV's 6700; OpenPGP sizes its buffer for every key.
pub fn header(out: &mut [u8], tag: &[u8], n: usize) -> Result<usize, Sw> {
    if n > u16::MAX as usize || out.len() < tag.len() {
        return Err(Sw::WRONG_LENGTH);
    }
    out[..tag.len()].copy_from_slice(tag);
    let length = write_length(n as u16, &mut out[tag.len()..]).map_err(|_| Sw::WRONG_LENGTH)?;
    // Successful encoding bounds the complete header by out.len().
    Ok(tag.len().wrapping_add(length))
}

/// Write the headers that precede `public_bytes` of value. The caller streams
/// the value, including any SEC1 point prefix, then the RSA exponent object.
#[inline(never)]
pub fn envelope(
    out: &mut [u8],
    template: &[u8],
    tag: u8,
    public_bytes: usize,
) -> Result<usize, Sw> {
    let length_bytes = 1 + usize::from(public_bytes >= 128) + usize::from(public_bytes >= 256);
    let exponent = if tag == MODULUS {
        EXPONENT_OBJECT_BYTES
    } else {
        0
    };
    let outer = header(out, template, 1 + length_bytes + public_bytes + exponent)?;
    Ok(outer + header(&mut out[outer..], &[tag], public_bytes)?)
}

/// Write everything that precedes `n` native public bytes of a classic key:
/// an RSA modulus, X || Y after its SEC1 prefix, or a raw RFC 7748/8032 point.
#[inline(never)]
pub fn classic(out: &mut [u8], template: &[u8], algorithm: u8, n: usize) -> Result<usize, Sw> {
    if rsa(algorithm) {
        return envelope(out, template, MODULUS, n);
    }
    let raw = edwards(algorithm) || montgomery(algorithm);
    let mut at = envelope(out, template, POINT, n + usize::from(!raw))?;
    if !raw {
        *out.get_mut(at).ok_or(Sw::WRONG_LENGTH)? = EC_POINT_UNCOMPRESSED;
        at += 1;
    }
    Ok(at)
}

/// Encode the exponent object from the start of the native key workspace.
pub fn exponent_object(out: &mut [u8], key: &[u8]) {
    out[..2].copy_from_slice(&[EXPONENT, EXPONENT_BYTES as u8]);
    out[2..EXPONENT_OBJECT_BYTES].copy_from_slice(&key[..EXPONENT_BYTES]);
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::platform_api::alg;

    #[test]
    fn classic_prefixes_match_the_wire_layout_of_every_algorithm() {
        let cases: [(u8, usize, &[u8]); 11] = [
            (alg::P256, 64, &[0x7f, 0x49, 0x43, 0x86, 0x41, 0x04]),
            (alg::SECP256K1, 64, &[0x7f, 0x49, 0x43, 0x86, 0x41, 0x04]),
            (alg::P384, 96, &[0x7f, 0x49, 0x63, 0x86, 0x61, 0x04]),
            (
                alg::P521,
                132,
                &[0x7f, 0x49, 0x81, 0x88, 0x86, 0x81, 0x85, 0x04],
            ),
            (alg::SM2, 64, &[0x7f, 0x49, 0x43, 0x86, 0x41, 0x04]),
            (alg::ED25519, 32, &[0x7f, 0x49, 0x22, 0x86, 0x20]),
            (alg::X25519, 32, &[0x7f, 0x49, 0x22, 0x86, 0x20]),
            (alg::ED448, 57, &[0x7f, 0x49, 0x3b, 0x86, 0x39]),
            (alg::X448, 56, &[0x7f, 0x49, 0x3a, 0x86, 0x38]),
            (
                alg::RSA2048,
                256,
                &[0x7f, 0x49, 0x82, 0x01, 0x0a, 0x81, 0x82, 0x01, 0x00],
            ),
            (
                alg::RSA4096,
                512,
                &[0x7f, 0x49, 0x82, 0x02, 0x0a, 0x81, 0x82, 0x02, 0x00],
            ),
        ];
        for (algorithm, n, expected) in cases {
            let mut out = [0xa5; 12];
            let length = classic(&mut out, &TEMPLATE, algorithm, n).unwrap();
            assert_eq!(&out[..length], expected, "algorithm {algorithm}");
            assert!(out[length..].iter().all(|&byte| byte == 0xa5));
            for short in 0..length {
                assert_eq!(
                    classic(&mut out[..short], &TEMPLATE, algorithm, n),
                    Err(Sw::WRONG_LENGTH)
                );
            }
        }
    }

    /// Frozen OpenPGP and PIV encoders from before they shared this module.
    fn openpgp_reference(out: &mut std::vec::Vec<u8>, algorithm: u8, n: usize) {
        let push = |out: &mut std::vec::Vec<u8>, tag: &[u8], n: usize| {
            out.extend_from_slice(tag);
            let mut length = [0; 3];
            let bytes = write_length(n as u16, &mut length).unwrap();
            out.extend_from_slice(&length[..bytes]);
        };
        let raw = edwards(algorithm) || montgomery(algorithm);
        let inner = if rsa(algorithm) {
            n + 4 + 6
        } else {
            n + if raw {
                2
            } else if n + 1 < 128 {
                2 + 1
            } else {
                3 + 1
            }
        };
        push(out, &[0x7f, 0x49], inner);
        if rsa(algorithm) {
            push(out, &[0x81], n);
        } else {
            push(out, &[0x86], n + usize::from(!raw));
            if !raw {
                out.push(0x04);
            }
        }
    }
    fn piv_reference(out: &mut [u8], template: &[u8], tag: u8, n: usize) -> usize {
        let length_bytes = 1 + usize::from(n >= 128) + usize::from(n >= 256);
        let exponent = if tag == 0x81 { 6 } else { 0 };
        let mut at = template.len();
        out[..at].copy_from_slice(template);
        at += write_length((1 + length_bytes + n + exponent) as u16, &mut out[at..]).unwrap();
        out[at] = tag;
        at += 1;
        at + write_length(n as u16, &mut out[at..]).unwrap()
    }

    #[test]
    fn shared_encoder_matches_both_previous_encoders() {
        for (algorithm, n) in [
            (alg::P256, 64),
            (alg::SECP256K1, 64),
            (alg::P384, 96),
            (alg::P521, 132),
            (alg::ED25519, 32),
            (alg::X25519, 32),
            (alg::ED448, 57),
            (alg::X448, 56),
            (alg::RSA2048, 256),
            (alg::RSA3072, 384),
            (alg::RSA4096, 512),
        ] {
            let mut expected = std::vec::Vec::new();
            openpgp_reference(&mut expected, algorithm, n);
            let mut out = [0; 12];
            let length = classic(&mut out, &TEMPLATE, algorithm, n).unwrap();
            assert_eq!(out[..length], expected);
        }
        // PIV also wraps post-quantum keys and uses a metadata template.
        for template in [&TEMPLATE[..], &[0x04]] {
            for tag in [MODULUS, POINT, 0x87, 0x88] {
                for n in (0..=2600).chain([u16::MAX as usize - 16]) {
                    let (mut expected, mut out) = ([0; 12], [0; 12]);
                    let length = piv_reference(&mut expected, template, tag, n);
                    assert_eq!(envelope(&mut out, template, tag, n), Ok(length));
                    assert_eq!(out, expected);
                }
            }
        }
        assert_eq!(
            envelope(&mut [0; 12], &TEMPLATE, POINT, u16::MAX as usize),
            Err(Sw::WRONG_LENGTH)
        );
    }

    #[test]
    fn exponent_object_copies_the_native_exponent() {
        let mut out = [0; EXPONENT_OBJECT_BYTES];
        exponent_object(&mut out, &[0x00, 0x01, 0x00, 0x01, 0xff]);
        assert_eq!(out, [0x82, 0x04, 0x00, 0x01, 0x00, 0x01]);
    }
}
