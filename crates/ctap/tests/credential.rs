// SPDX-License-Identifier: Apache-2.0
use canokey_ctap::credential::{self, KdfLabel, Scheme};

#[test]
fn single_block_counter_input_encodes_bit_length_and_all_context() {
    let id = [0x22; 34];
    let rp = [0x31; 32];
    let settings = [0x11, 0x80, 0xff, 0xfe, 0x00, 0x00, 0x00, 0x01];
    let mut buffer = [0xa5; credential::KDF_INPUT_BYTES];
    assert_eq!(
        credential::counter_input(KdfLabel::HandleMacKey, 32, |_| 0, &mut buffer),
        &[0, 0, 0, 1, 0, 0, 0, 0, 1, 0]
    );
    for (size, bit_length) in [
        (32, [0, 0, 1, 0]),
        (48, [0, 0, 1, 128]),
        (57, [0, 0, 1, 200]),
    ] {
        for sm2 in [None, Some(&settings)] {
            let expected = [
                &[0, 0, 0, 1, 1, 0][..],
                &id[..18],
                &rp[..],
                sm2.map_or(&[][..], |settings| settings.as_slice()),
                &bit_length,
            ]
            .concat();
            let input = credential::counter_input(
                KdfLabel::SigningSeed,
                size,
                |out| credential::handle_context(&id, &rp, sm2, out),
                &mut buffer,
            );
            assert_eq!(input, expected);
        }
    }
}

#[test]
fn scheme_discriminators_and_layout_are_fixed_and_not_native_algorithm_ids() {
    let schemes = [
        (Scheme::P256, Some(-7)),
        (Scheme::Ed25519, Some(-8)),
        (Scheme::Sm2, None),
        (Scheme::MlDsa65, Some(-49)),
        (Scheme::MlDsa44, Some(-48)),
        (Scheme::P384, Some(-35)),
        (Scheme::Ed448, Some(-53)),
        (Scheme::MlDsa87, Some(-50)),
        (Scheme::Esp256, Some(-9)),
        (Scheme::Esp384, Some(-51)),
        (Scheme::Ed25519Explicit, Some(-19)),
    ];
    for byte in 0x00..=0xff {
        assert_eq!(
            Scheme::decode(byte),
            schemes.get(usize::from(byte)).map(|&(scheme, _)| scheme)
        );
    }
    for (scheme, fixed_cose) in schemes {
        assert_eq!(scheme.fixed_cose(), fixed_cose);
        if let Some(algorithm) = fixed_cose {
            assert_eq!(Scheme::from_fixed_cose(algorithm), Some(scheme));
            assert_eq!(Scheme::from_fixed_cose(algorithm + 256), None);
            assert_eq!(Scheme::from_fixed_cose(algorithm - 256), None);
        }
    }
    assert_eq!(Scheme::from_fixed_cose(0), None);
    assert_eq!((credential::NONCE_OFFSET, credential::NONCE_BYTES), (2, 16));
    assert_eq!(
        (
            credential::TAG_OFFSET,
            credential::TAG_BYTES,
            credential::ID_BYTES
        ),
        (18, 16, 34)
    );
    assert_eq!(credential::KDF_INPUT_BYTES, 76);
    assert_eq!(
        (
            credential::RESIDENT,
            credential::CRED_PROTECT_MASK,
            credential::THIRD_PARTY_PAYMENT
        ),
        (0x04, 0x03, 0x10)
    );
}
