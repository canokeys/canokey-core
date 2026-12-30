// SPDX-License-Identifier: Apache-2.0
extern crate std;
use super::*;
use std::{vec, vec::Vec};

fn request(map: Option<&[u8]>, protocol: u8, full: bool) -> Vec<u8> {
    // Unknown fields before and after the parameter map must not be authenticated.
    let mut wire = vec![if map.is_some() { 0xa6 } else { 0xa5 }, 0, 0x78, 70];
    wire.extend_from_slice(&[b'x'; 70]);
    wire.extend_from_slice(&[1, 3]);
    if let Some(map) = map {
        wire.push(2);
        wire.extend_from_slice(map);
    }
    wire.extend_from_slice(&[3, protocol, 4]);
    let auth_len = if protocol == 1 {
        wire.push(0x50);
        16
    } else {
        wire.extend_from_slice(&[0x58, 32]);
        32
    };
    wire.extend_from_slice(&[0x5a; 32][..auth_len]);
    wire.push(5);
    if full {
        let len = super::super::MAX_REQUEST - 1 - wire.len() - 3;
        wire.push(0x59);
        wire.extend_from_slice(&(len as u16).to_be_bytes());
        wire.resize(super::super::MAX_REQUEST - 1, 0xa5);
    } else {
        wire.push(0x80);
    }
    wire
}

#[test]
fn in_place_authentication_preserves_exact_map_and_erases_the_source() {
    let maps: [Option<&[u8]>; 3] = [
        None,
        Some(b"\xa0"),
        Some(b"\xa3\x01\x08\x02\x81\x63\xe4\xbe\x8b\x03\xf4"),
    ];
    for command in [super::super::CONFIG, 0x0a, 0x41] {
        for map in maps {
            for protocol in [1, 2] {
                for full in [false, true] {
                    let wire = request(map, protocol, full);
                    for split in 0..=wire.len() {
                        let mut parser = Parser::new(command);
                        parser.consume(&wire[..split]);
                        parser.consume(&[]);
                        parser.consume(&wire[split..]);
                        let params = match parser.finish().unwrap() {
                            Command::Config(p) | Command::Management(p) => p,
                            _ => unreachable!(),
                        };
                        let mut expected = vec![0xff; 32];
                        expected.extend_from_slice(&[super::super::CONFIG, 3]);
                        expected.extend_from_slice(map.unwrap_or_default());
                        assert_eq!(&params.message[params.start..params.len], expected);
                        assert_eq!(
                            &params.auth[..params.auth_len],
                            &[0x5a; 32][..if protocol == 1 { 16 } else { 32 }]
                        );
                        assert!(parser.fields.params.message.iter().all(|&b| b == 0));
                        assert_eq!(parser.fields.params.auth, [0; 32]);
                        assert!(matches!(parser.finish(), Err(Status::MissingParameter)));
                        if map.is_some() {
                            // No relocation: the large leading unknown field is
                            // reflected in the authenticated map's stored offset.
                            assert!(params.start > 70);
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn failed_and_oversized_envelopes_keep_first_error_and_can_be_wiped() {
    for command in [super::super::CONFIG, 0x0a, 0x41] {
        let mut parser = Parser::new(command);
        parser.consume(b"\xa2\x01\x03");
        parser.consume(b"\x04\x41x"); // Invalid auth length.
        parser.consume(&[0xff; super::super::MAX_REQUEST]);
        assert!(matches!(parser.finish(), Err(Status::InvalidParameter)));
        parser.clear(&canokey_platform_api::default_memory());
        assert!(parser.fields.params.message.iter().all(|&b| b == 0));
        assert_eq!(parser.fields.params.auth, [0; 32]);

        let mut wire = request(Some(b"\xa0"), 2, true);
        wire.push(0);
        for split in [0, 1, wire.len() - 1, wire.len()] {
            let mut parser = Parser::new(command);
            parser.consume(&wire[..split]);
            parser.consume(&wire[split..]);
            assert!(matches!(parser.finish(), Err(Status::InvalidCbor)));
        }
    }
}

// Lengths below 24 must use the one-byte header.
fn push_auth_header(wire: &mut Vec<u8>, length: usize) {
    if length < 24 {
        wire.push(0x40 | length as u8);
    } else {
        wire.extend_from_slice(&[0x58, length as u8]);
    }
}

fn admission(command: u8, wire: &[u8], split: usize) -> Result<Parameters, Status> {
    let mut parser = Parser::new(command);
    parser.consume(&wire[..split]);
    parser.consume(&wire[split..]);
    match parser.finish()? {
        Command::Config(p) | Command::Management(p) => Ok(p),
        _ => unreachable!(),
    }
}

/// Every split of the same bytes must report the same first error.
fn assert_admission(command: u8, wire: &[u8], expected: Option<Status>) {
    for split in 0..=wire.len() {
        assert_eq!(
            admission(command, wire, split).err(),
            expected,
            "command {command:02x} split {split}: {wire:02x?}"
        );
    }
}

#[test]
fn malformed_envelopes_keep_their_exact_status() {
    // One byte of auth data past, and one short of, each protocol's length.
    let auth = |length: usize, body: usize| {
        let mut wire = vec![0xa3, 0x01, 0x03, 0x03, 0x01, 0x04];
        push_auth_header(&mut wire, length);
        wire.extend_from_slice(&[0x5a; 64][..body]);
        wire
    };
    let (auth_15, auth_17) = (auth(15, 15), auth(17, 17));
    let (auth_31, auth_33) = (auth(31, 31), auth(33, 33));
    let auth_truncated = auth(16, 15);
    let mut auth_wide_length = vec![0xa2, 0x01, 0x03, 0x04, 0x58, 0x10];
    auth_wide_length.extend_from_slice(&[0x5a; 16]);
    let common: &[(&[u8], Status)] = &[
        // Top-level type and truncation.
        (&[0x80], Status::UnexpectedType),
        (&[0x01], Status::UnexpectedType),
        (&[0xa1], Status::InvalidCbor),
        (&[0xa1, 0x01], Status::InvalidCbor),
        (&[0xa1, 0x01, 0x18], Status::InvalidCbor),
        (&[0xa1, 0x01, 0x03, 0x00], Status::InvalidCbor),
        (&[0xbf, 0x01, 0x03, 0xff], Status::InvalidCbor),
        (&[0xa0], Status::MissingParameter),
        (&[0xa1, 0x03, 0x01], Status::MissingParameter),
        // Map keys: type, duplicates and order, including unknown labels.
        (&[0xa1, 0x41, 0x01, 0x01], Status::UnexpectedType),
        (&[0xa1, 0x61, 0x78, 0x01], Status::UnexpectedType),
        (&[0xa2, 0x01, 0x03, 0x01, 0x03], Status::InvalidCbor),
        (&[0xa2, 0x03, 0x01, 0x01, 0x03], Status::InvalidCbor),
        (
            &[0xa3, 0x01, 0x03, 0x20, 0x00, 0x05, 0x00],
            Status::InvalidCbor,
        ),
        (
            &[0xa3, 0x01, 0x03, 0x18, 0x99, 0x00, 0x18, 0x99, 0x00],
            Status::InvalidCbor,
        ),
        // Field types and ranges.
        (&[0xa1, 0x01, 0x20], Status::UnexpectedType),
        (&[0xa1, 0x01, 0x41, 0x01], Status::UnexpectedType),
        (&[0xa1, 0x01, 0x19, 0x01, 0x00], Status::InvalidParameter),
        (&[0xa2, 0x01, 0x03, 0x02, 0x80], Status::UnexpectedType),
        (&[0xa2, 0x01, 0x03, 0x02, 0x01], Status::UnexpectedType),
        (&[0xa2, 0x01, 0x03, 0x03, 0x00], Status::InvalidParameter),
        (&[0xa2, 0x01, 0x03, 0x03, 0x03], Status::InvalidParameter),
        (&[0xa2, 0x01, 0x03, 0x03, 0x20], Status::InvalidParameter),
        (
            &[0xa2, 0x01, 0x03, 0x03, 0x41, 0x01],
            Status::UnexpectedType,
        ),
        (&[0xa2, 0x01, 0x03, 0x04, 0x01], Status::UnexpectedType),
        (
            &[0xa2, 0x01, 0x03, 0x04, 0x61, 0x78],
            Status::UnexpectedType,
        ),
        (&[0xa2, 0x01, 0x03, 0x04, 0x40], Status::InvalidParameter),
        (&auth_15, Status::InvalidParameter),
        (&auth_17, Status::InvalidParameter),
        (&auth_31, Status::InvalidParameter),
        (&auth_33, Status::InvalidParameter),
        (&auth_truncated, Status::InvalidCbor),
        // Lengths and integers must use their shortest encoding.
        (&auth_wide_length, Status::InvalidCbor),
        (&[0xa1, 0x01, 0x18, 0x03], Status::InvalidCbor),
        // Unknown values may nest four containers, not five.
        (
            &[0xa2, 0x01, 0x03, 0x05, 0x81, 0x81, 0x81, 0x81, 0x81, 0x00],
            Status::InvalidCbor,
        ),
        // A field error is reported before the truncation that follows it.
        (&[0xa3, 0x01, 0x03, 0x03, 0x03], Status::InvalidParameter),
    ];
    for command in [super::super::CONFIG, 0x0a, 0x41] {
        for &(wire, status) in common {
            assert_admission(command, wire, Some(status));
        }
        for wire in [
            &[0xa1, 0x01, 0x03][..],
            &[0xa2, 0x01, 0x03, 0x02, 0xa0],
            &[0xa2, 0x01, 0x03, 0x05, 0x81, 0x81, 0x81, 0x81, 0x00],
            &[0xa2, 0x01, 0x03, 0x20, 0x41, 0x00],
        ] {
            assert_admission(command, wire, None);
        }
    }
    // Only authenticatorConfig reports a bare command and its unsupported
    // subcommands here; management leaves subcommands to its own dispatch.
    assert_admission(super::super::CONFIG, &[], Some(Status::UnhandledRequest));
    assert_admission(0x0a, &[], Some(Status::InvalidCbor));
    for subcommand in 0..=0xff {
        let wire = [0xa1, 0x01, 0x18, subcommand];
        let wire = if subcommand < 24 {
            vec![0xa1, 0x01, subcommand]
        } else {
            wire.to_vec()
        };
        let supported = crate::config::authenticator_config::SUPPORTED.contains(&subcommand);
        assert_admission(
            super::super::CONFIG,
            &wire,
            (!supported).then_some(Status::InvalidParameter),
        );
        assert_admission(0x0a, &wire, None);
    }
}

#[test]
fn auth_length_must_match_the_config_protocol() {
    for (protocol, length, mismatch) in
        [(1, 16, false), (1, 32, true), (2, 16, true), (2, 32, false)]
    {
        let mut wire = vec![0xa3, 0x01, 0x03, 0x03, protocol, 0x04];
        push_auth_header(&mut wire, length);
        wire.extend_from_slice(&[0x5a; 32][..length]);
        assert_admission(
            super::super::CONFIG,
            &wire,
            mismatch.then_some(Status::InvalidParameter),
        );
        // Management compares the proof with its protocol during authentication.
        assert_admission(0x0a, &wire, None);
    }
    // A missing protocol is reported after admission.
    let mut wire = vec![0xa2, 0x01, 0x03, 0x04, 0x50];
    wire.extend_from_slice(&[0x5a; 16]);
    assert_admission(super::super::CONFIG, &wire, None);
}

#[test]
fn config_parameters_keep_their_exact_status() {
    let long_rp = {
        let mut map = vec![0xa1, 0x02, 0x81, 0x78, 0xff];
        map.extend_from_slice(&[b'x'; 255]);
        map
    };
    let maximum_rp = {
        let mut map = vec![0xa1, 0x02, 0x81, 0x78, 0xfe];
        map.extend_from_slice(&[b'x'; 254]);
        map
    };
    let cases: &[(&[u8], Option<Status>)] = &[
        (&[0xa1, 0x01, 0x18, 0x3f], None),
        (&[0xa1, 0x01, 0x18, 0x40], Some(Status::InvalidParameter)),
        (&[0xa1, 0x01, 0x20], Some(Status::InvalidParameter)),
        (&[0xa1, 0x01, 0xf5], Some(Status::UnexpectedType)),
        (&[0xa1, 0x02, 0x80], None),
        (&[0xa1, 0x02, 0x84, 0x60, 0x60, 0x60, 0x60], None),
        (
            &[0xa1, 0x02, 0x85, 0x60, 0x60, 0x60, 0x60, 0x60],
            Some(Status::KeyStoreFull),
        ),
        (&[0xa1, 0x02, 0xa0], Some(Status::UnexpectedType)),
        (
            &[0xa1, 0x02, 0x81, 0x41, 0x78],
            Some(Status::UnexpectedType),
        ),
        (&[0xa1, 0x02, 0x81, 0x80], Some(Status::UnexpectedType)),
        (&[0xa1, 0x02, 0x81, 0x61, 0xff], Some(Status::InvalidCbor)),
        (&long_rp, Some(Status::InvalidLength)),
        (&maximum_rp, None),
        (&[0xa1, 0x03, 0xf5], None),
        (&[0xa1, 0x03, 0x01], Some(Status::UnexpectedType)),
        // Duplicate, reordered, non-integer and unknown parameter keys.
        (&[0xa2, 0x01, 0x04, 0x01, 0x04], Some(Status::InvalidCbor)),
        (&[0xa2, 0x03, 0xf5, 0x01, 0x04], Some(Status::InvalidCbor)),
        (&[0xa1, 0x61, 0x78, 0x00], Some(Status::UnexpectedType)),
        (&[0xa2, 0x01, 0x04, 0x04, 0x81, 0x41, 0x00], None),
        (&[0xa2, 0x01, 0x04, 0x20, 0xa1, 0x61, 0x78, 0x00], None),
        (&[0xa1, 0x04, 0x81, 0x81, 0x81, 0x81, 0x00], None),
        (
            &[0xa1, 0x04, 0x81, 0x81, 0x81, 0x81, 0x81, 0x00],
            Some(Status::InvalidCbor),
        ),
        (&[0xa1, 0x01], Some(Status::InvalidCbor)),
    ];
    for &(map, status) in cases {
        let mut wire = vec![0xa2, 0x01, 0x03, 0x02];
        wire.extend_from_slice(map);
        assert_admission(super::super::CONFIG, &wire, status);
    }
}

#[test]
fn admitted_parameters_keep_every_field() {
    let map = [
        0xa3, 0x01, 0x08, 0x02, 0x82, 0x61, b'a', 0x62, b'b', b'c', 0x03, 0xf5,
    ];
    let mut wire = vec![0xa4, 0x01, 0x03, 0x02];
    wire.extend_from_slice(&map);
    wire.extend_from_slice(&[0x03, 0x01, 0x04, 0x50]);
    wire.extend_from_slice(&[0x5a; 16]);
    for split in 0..=wire.len() {
        let p = admission(super::super::CONFIG, &wire, split).unwrap();
        assert_eq!((p.subcommand, p.protocol, p.auth_len), (3, 1, 16));
        assert_eq!((p.minimum, p.force, p.rp_count), (Some(8), true, Some(2)));
        let rps = p.rps[..2].iter().map(|&(at, n)| {
            let at = usize::from(at);
            &p.message[at..at + usize::from(n)]
        });
        assert!(rps.eq([&b"a"[..], b"bc"]));
        assert_eq!(p.message[p.start + PREFIX..p.len], map);

        // Management keeps the map opaque to configuration fields.
        let p = admission(0x0a, &wire, split).unwrap();
        assert_eq!((p.subcommand, p.protocol, p.auth_len), (3, 1, 16));
        assert_eq!((p.minimum, p.force, p.rp_count), (None, false, None));
        assert_eq!(p.message[p.start + PREFIX..p.len], map);
    }
}
