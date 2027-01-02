// SPDX-License-Identifier: Apache-2.0
//! Authenticated durable upload, never generic request staging in Flash.
use super::{Command, Session, Status, crypto::equal, pin};
use crate::{
    platform_api::{DigestOperation, HashState, Platform, Record, StorageError},
    runtime::workspace::Workspace,
};
use canokey_ctap::request::large_blob::{EMPTY, Operation};
use canokey_platform_api::{Crypto as _, Device as _, Storage as _};
use canokey_protocol::cbor::Encoder;

pub(super) const LIMIT: u16 = 4096;
const FRAGMENT: usize = super::MAX_REQUEST - 64;
// Parsed offsets fit u16 and fragments fit FRAGMENT, even before LIMIT checks.
const _: () = assert!(FRAGMENT <= usize::MAX - u16::MAX as usize);
pub(super) type Parameters = canokey_ctap::request::large_blob::Parameters<FRAGMENT>;
type Fields = canokey_ctap::request::large_blob::Fields<Status, FRAGMENT, LIMIT>;

pub struct Parser {
    decoder: super::request_decoder::RequestDecoder,
    fields: Fields,
}
impl Parser {
    pub const fn new() -> Self {
        Self {
            decoder: super::request_decoder::RequestDecoder::large_blob(),
            fields: Fields::new(),
        }
    }
    // Share this parser across HID and APDU callers on size-constrained targets.
    #[inline(never)]
    pub fn consume(&mut self, bytes: &[u8]) {
        let fields = &mut self.fields;
        self.decoder
            .consume(bytes, &mut |event, _| fields.event(event));
    }
    pub(crate) fn clear(&mut self, memory: &(impl crate::platform_api::Memory + ?Sized)) {
        memory.wipe(&mut self.fields.params.bytes);
        memory.wipe(&mut self.fields.params.auth);
    }
    #[inline(never)]
    pub fn finish(&mut self) -> Result<Command, Status> {
        self.decoder.finish()?;
        self.fields.finish()?;
        let p = &mut self.fields;
        // The validated fields belong to the command moved out below.
        p.discard();
        Ok(Command::LargeBlob(core::mem::replace(
            &mut p.params,
            Parameters::new(),
        )))
    }
}

#[derive(PartialEq, Eq)]
enum UploadState {
    Idle,
    Unauthenticated,
    TokenBound,
}

pub(super) struct Upload {
    state: UploadState,
    length: u16,
    next: u16,
    checksum: [u8; 16],
    hash: HashState,
}
impl Upload {
    pub const fn new() -> Self {
        Self {
            state: UploadState::Idle,
            length: 0,
            next: 0,
            checksum: [0; 16],
            hash: HashState {
                bytes: [0; crate::platform_api::HASH_STATE_BYTES],
            },
        }
    }

    fn retire(&mut self, memory: &(impl crate::platform_api::Memory + ?Sized)) {
        memory.wipe(&mut self.hash.bytes);
        memory.wipe(&mut self.checksum);
        self.state = UploadState::Idle;
    }

    pub(super) fn token_bound(&self) -> bool {
        self.state == UploadState::TokenBound
    }
}
impl Session {
    pub(super) fn abort_blob(&mut self, p: &mut Platform<'_, impl crate::platform_api::Backends>) {
        if self.upload.state != UploadState::Idle {
            let _ = p
                .crypto
                .digest(DigestOperation::Abort, &mut self.upload.hash, &[], &mut []);
            p.storage.stage_abort();
            self.upload.retire(p.memory);
        }
    }
    #[inline(never)]
    pub(super) fn large_blob(
        &mut self,
        params: &mut Parameters,
        w: &mut Workspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<usize, Status> {
        let result = self.large_blob_inner(params, w, p);
        // Offset validation precedes authentication and staging. Reject the
        // fragment without discarding the accepted prefix, so the client can
        // retry at the expected offset. Other errors still abort the upload.
        if result.is_err() && !matches!(result, Err(Status::InvalidSequence)) {
            self.abort_blob(p);
        }
        result
    }
    fn large_blob_inner(
        &mut self,
        params: &mut Parameters,
        w: &mut Workspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<usize, Status> {
        let offset = usize::from(params.offset);
        let n = match params.operation {
            Operation::Get(count) => {
                let size = match p.storage.size(Record::CtapLargeBlob) {
                    Ok(n) => Some(n as usize),
                    Err(StorageError::Missing) => None,
                    _ => return Err(Status::Other),
                };
                let total = size.unwrap_or(EMPTY.len());
                if total > usize::from(LIMIT) || offset > total {
                    return Err(Status::InvalidParameter);
                }
                let n = usize::from(count).min(total - offset);
                processing(p)?;
                w.output[0] = 0;
                let mut e = Encoder::new(&mut w.output[1..]);
                e.map(1)
                    .u8(1)
                    .bytes_len(n as u64)
                    .finish()
                    .map_err(|_| Status::Other)?;
                let prefix = crate::runtime::workspace::OUTPUT_BYTES - e.writer().len();
                if size.is_some() {
                    self.auth_response = Some(super::Response::Blob {
                        offset: offset as u32,
                        length: n,
                        prefix,
                    });
                } else {
                    w.output[prefix..prefix + n].copy_from_slice(&EMPTY[offset..offset + n]);
                }
                return Ok(prefix + n);
            }
            Operation::Set(fragment_len) => usize::from(fragment_len),
        };
        if offset != 0
            && (self.upload.state == UploadState::Idle || offset != usize::from(self.upload.next))
        {
            return Err(Status::InvalidSequence);
        }
        let policy = pin::policy(p)?;
        let required = policy.pin_length != 0 || policy.flags & pin::ALWAYS_UV != 0;
        if required {
            let auth_len = params.auth_len.ok_or(Status::PuatRequired)?.get();
            if params.protocol == 0 {
                return Err(Status::MissingParameter);
            }
            // CTAP largeBlobs proof: 32*FF || 0C00 || offset(uint32LE) || SHA256(fragment).
            const COMMAND_AT: usize = 32;
            const OFFSET_AT: usize = COMMAND_AT + 2;
            const HASH_AT: usize = OFFSET_AT + 4;
            let mut message = [0xff; HASH_AT + 32];
            message[COMMAND_AT..OFFSET_AT].copy_from_slice(&[super::LARGE_BLOBS, 0x00]);
            message[OFFSET_AT..HASH_AT].copy_from_slice(&(offset as u32).to_le_bytes());
            p.crypto
                .sha256(
                    &params.bytes[..n],
                    // HASH_AT leaves exactly the SHA-256 output width.
                    (&mut message[HASH_AT..]).try_into().unwrap(),
                )
                .map_err(|_| Status::Other)?;
            self.authorize(
                params.protocol,
                &params.auth[..usize::from(auth_len)],
                &message,
                pin::PERMISSION_LARGE_BLOB_WRITE,
                None,
                p,
            )?;
        }
        if let Some(length) = params.total {
            self.abort_blob(p);
            self.upload.length = length.get();
            self.upload.next = 0;
            self.upload.checksum.fill(0);
            p.storage.stage_begin().map_err(stage_status)?;
            p.storage
                .stage_target_or_abort(Record::CtapLargeBlob, Some(u32::from(length.get())))
                .map_err(stage_status)?;
            self.upload.state = if required {
                UploadState::TokenBound
            } else {
                UploadState::Unauthenticated
            };
            p.crypto
                .digest(DigestOperation::Init, &mut self.upload.hash, &[], &mut [])
                .map_err(|_| Status::Other)?;
        }
        // The parser and the static bound above prove this sum cannot wrap.
        let end = offset.wrapping_add(n);
        if end > usize::from(self.upload.length) {
            return Err(Status::InvalidParameter);
        }
        processing(p)?;
        // An active upload retains a parsed length in 17..=LIMIT.
        let data_end = usize::from(self.upload.length.wrapping_sub(16));
        let hashed = n.min(data_end.saturating_sub(offset));
        p.crypto
            .digest(
                DigestOperation::Update,
                &mut self.upload.hash,
                &params.bytes[..hashed],
                &mut [],
            )
            .map_err(|_| Status::Other)?;
        if hashed < n {
            // A fragment crossing data_end starts the checksum at zero;
            // fragments already in the checksum retain their relative offset.
            let start = offset.saturating_sub(data_end);
            let tail = &params.bytes[hashed..n];
            self.upload.checksum[start..][..tail.len()].copy_from_slice(tail);
        }
        // This is the requested durable blob, written only after authentication.
        p.storage
            .stage_append(&params.bytes[..n])
            .map_err(stage_status)?;
        // Offset equals the old cursor (or zero); end was bounded by length.
        self.upload.next = end as u16;
        if self.upload.next == self.upload.length {
            let mut digest = [0; 32];
            p.crypto
                .digest(
                    DigestOperation::Final,
                    &mut self.upload.hash,
                    &[],
                    &mut digest,
                )
                .map_err(|_| Status::Other)?;
            if !equal(&digest[..16], &self.upload.checksum) {
                return Err(Status::IntegrityFailure);
            }
            super::check_cancel(p.device)?;
            p.storage
                .stage_commit(Record::CtapLargeBlob)
                .map_err(stage_status)?;
            self.upload.retire(p.memory);
        }
        w.output[0] = 0;
        Ok(1)
    }
}

fn stage_status(error: crate::platform_api::StorageError) -> Status {
    if error == crate::platform_api::StorageError::NoSpace {
        Status::LargeBlobFull
    } else {
        Status::Other
    }
}

fn processing(p: &mut Platform<'_, impl crate::platform_api::Backends>) -> Result<(), Status> {
    if !p.device.contactless() {
        p.device.keepalive(false);
    }
    super::check_cancel(p.device)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::applets::ctap::resident::tests::Records;
    use crate::runtime::workspace::SessionWorkspace;

    #[test]
    fn invalid_operation_or_length_preserves_status() {
        let cases: &[(&[u8], Status)] = &[
            (b"\xa3\x01\x01\x02\x41x\x03\x00", Status::InvalidParameter),
            (b"\xa1\x03\x00", Status::InvalidParameter),
            (b"\xa2\x02\x41x\x03\x00", Status::InvalidParameter),
            (b"\xa3\x02\x41x\x03\x00\x04\x10", Status::InvalidParameter),
            (
                b"\xa3\x02\x41x\x03\x00\x04\x19\x10\x01",
                Status::LargeBlobFull,
            ),
        ];
        for &(body, status) in cases {
            let mut parser = Parser::new();
            parser.consume(body);
            assert_eq!(parser.finish().err(), Some(status), "{body:02x?}");
        }
    }

    extern crate std;
    use core::num::{NonZeroU8, NonZeroU16};
    use std::{vec, vec::Vec};

    fn admission(wire: &[u8], split: usize) -> Result<Parameters, Status> {
        let mut parser = Parser::new();
        parser.consume(&wire[..split]);
        parser.consume(&wire[split..]);
        match parser.finish()? {
            Command::LargeBlob(params) => Ok(params),
            _ => unreachable!(),
        }
    }

    /// Every split of the same bytes must report the same first error.
    fn assert_admission(wire: &[u8], expected: Option<Status>) {
        for split in 0..=wire.len() {
            assert_eq!(
                admission(wire, split).err(),
                expected,
                "split {split}: {wire:02x?}"
            );
        }
    }

    fn set(fragment: usize, tail: &[u8]) -> Vec<u8> {
        let mut wire = vec![0xa3, 0x02, 0x59];
        wire.extend_from_slice(&(fragment as u16).to_be_bytes());
        wire.resize(wire.len() + fragment, 0xa5);
        wire.extend_from_slice(tail);
        wire
    }

    #[test]
    fn malformed_requests_keep_their_exact_status() {
        // Unlike other requests, byte strings may use a wider length header.
        let auth = |protocol: Option<u8>, length: usize, body: usize| {
            let mut wire = vec![0xa3 + u8::from(protocol.is_some())];
            wire.extend_from_slice(&[0x02, 0x41, b'x', 0x03, 0x01, 0x05, 0x58, length as u8]);
            wire.extend_from_slice(&[0x5a; 64][..body]);
            if let Some(protocol) = protocol {
                wire.extend_from_slice(&[0x06, protocol]);
            }
            wire
        };
        let cases: &[(&[u8], Status)] = &[
            // Top-level type and truncation.
            (&[], Status::InvalidCbor),
            (&[0x80], Status::UnexpectedType),
            (&[0xa2, 0x01, 0x01, 0x03], Status::InvalidCbor),
            (&[0xa2, 0x01, 0x01, 0x03, 0x00, 0x00], Status::InvalidCbor),
            (&[0xa2, 0x02, 0x42, b'x'], Status::InvalidCbor),
            (&[0xbf, 0x01, 0x01, 0x03, 0x00, 0xff], Status::InvalidCbor),
            // Map keys: type, duplicates and order.
            (&[0xa1, 0x41, 0x01, 0x01], Status::UnexpectedType),
            (&[0xa2, 0x01, 0x01, 0x01, 0x01], Status::InvalidCbor),
            (&[0xa2, 0x03, 0x00, 0x01, 0x01], Status::InvalidCbor),
            (
                &[0xa3, 0x01, 0x01, 0x20, 0x00, 0x03, 0x00],
                Status::InvalidCbor,
            ),
            // Integer fields.
            (&[0xa1, 0x01, 0x20], Status::UnexpectedType),
            (&[0xa1, 0x03, 0x41, 0x00], Status::UnexpectedType),
            (&[0xa1, 0x04, 0x60], Status::UnexpectedType),
            (&[0xa1, 0x06, 0x20], Status::UnexpectedType),
            (&[0xa1, 0x01, 0x19, 0x04, 0xd1], Status::InvalidLength),
            (
                &[0xa1, 0x01, 0x1b, 0, 0, 0, 1, 0, 0, 0, 0],
                Status::InvalidLength,
            ),
            (&[0xa1, 0x03, 0x1a, 0, 1, 0, 0], Status::InvalidParameter),
            (&[0xa1, 0x04, 0x1a, 0, 1, 0, 0], Status::LargeBlobFull),
            (&[0xa1, 0x06, 0x00], Status::InvalidParameter),
            (&[0xa1, 0x06, 0x03], Status::InvalidParameter),
            (&[0xa1, 0x06, 0x1a, 0, 1, 0, 1], Status::InvalidParameter),
            // Byte fields.
            (&[0xa1, 0x02, 0x01], Status::UnexpectedType),
            (&[0xa1, 0x02, 0x61, b'x'], Status::UnexpectedType),
            (&[0xa1, 0x05, 0x01], Status::UnexpectedType),
            (&[0xa1, 0x05, 0x40], Status::InvalidParameter),
            // Combinations checked after the whole map is accepted.
            (&[0xa0], Status::InvalidParameter),
            (&[0xa1, 0x01, 0x01], Status::InvalidParameter),
            (
                &[0xa3, 0x01, 0x01, 0x03, 0x00, 0x04, 0x11],
                Status::InvalidParameter,
            ),
            (
                &[0xa3, 0x01, 0x01, 0x03, 0x00, 0x06, 0x01],
                Status::InvalidParameter,
            ),
            (
                &[0xa3, 0x02, 0x41, b'x', 0x03, 0x00, 0x04, 0x00],
                Status::InvalidParameter,
            ),
            (
                &[0xa3, 0x02, 0x41, b'x', 0x03, 0x01, 0x04, 0x11],
                Status::InvalidParameter,
            ),
            (
                &[0xa3, 0x02, 0x41, b'x', 0x03, 0x01, 0x04, 0x00],
                Status::InvalidParameter,
            ),
            // Unknown values may nest four containers, not five.
            (
                &[
                    0xa3, 0x01, 0x01, 0x03, 0x00, 0x07, 0x81, 0x81, 0x81, 0x81, 0x81, 0x00,
                ],
                Status::InvalidCbor,
            ),
        ];
        for &(wire, status) in cases {
            assert_admission(wire, Some(status));
        }
        for (protocol, length, body, status) in [
            (None, 15, 15, Some(Status::InvalidParameter)),
            (None, 17, 17, Some(Status::InvalidParameter)),
            (None, 31, 31, Some(Status::InvalidParameter)),
            (None, 33, 33, Some(Status::InvalidParameter)),
            (None, 16, 15, Some(Status::InvalidCbor)),
            // A missing protocol is reported only when authorization is needed.
            (None, 16, 16, None),
            (None, 32, 32, None),
            (Some(1), 16, 16, None),
            (Some(1), 32, 32, Some(Status::InvalidParameter)),
            (Some(2), 16, 16, Some(Status::InvalidParameter)),
            (Some(2), 32, 32, None),
        ] {
            assert_admission(&auth(protocol, length, body), status);
        }
        for wire in [
            &[0xa2, 0x01, 0x00, 0x03, 0x00][..],
            &[0xa2, 0x01, 0x19, 0x04, 0xd0, 0x03, 0x19, 0xff, 0xff],
            &[0xa2, 0x02, 0x40, 0x03, 0x01],
            &[0xa3, 0x02, 0x41, b'x', 0x03, 0x00, 0x04, 0x11],
            &[0xa3, 0x02, 0x41, b'x', 0x03, 0x00, 0x04, 0x19, 0x10, 0x00],
            &[
                0xa3, 0x01, 0x01, 0x03, 0x00, 0x07, 0x81, 0x81, 0x81, 0x81, 0x00,
            ],
            &[0xa3, 0x01, 0x01, 0x03, 0x00, 0x20, 0x41, 0x00],
        ] {
            assert_admission(wire, None);
        }
    }

    #[test]
    fn oversized_requests_keep_their_exact_status() {
        let tail = [0x03, 0x00, 0x04, 0x19, 0x10, 0x00];
        assert_admission(&set(FRAGMENT, &tail), None);
        assert_admission(&set(FRAGMENT + 1, &tail), Some(Status::InvalidLength));
        // The fragment header is rejected before any of its bytes arrive.
        assert_admission(&[0xa1, 0x02, 0x59, 0x04, 0xd1], Some(Status::InvalidLength));
        // Unknown values count against the whole-request limit.
        let request = |total: usize| {
            let mut wire = vec![0xa3, 0x01, 0x01, 0x03, 0x00, 0x07, 0x59];
            wire.extend_from_slice(&((total - 9) as u16).to_be_bytes());
            wire.resize(total, 0xa5);
            wire
        };
        let limit = crate::applets::ctap::MAX_REQUEST - 1;
        assert_admission(&request(limit), None);
        assert_admission(&request(limit + 1), Some(Status::InvalidCbor));
    }

    #[test]
    fn admitted_parameters_keep_every_field() {
        let mut wire = vec![
            0xa5, 0x02, 0x43, b'a', b'b', b'c', 0x03, 0x00, 0x04, 0x18, 0x20,
        ];
        wire.extend_from_slice(&[0x05, 0x58, 0x20]);
        wire.extend_from_slice(&[0x5a; 32]);
        wire.extend_from_slice(&[0x06, 0x02]);
        for split in 0..=wire.len() {
            let p = admission(&wire, split).unwrap();
            assert!(matches!(p.operation, Operation::Set(3)));
            assert_eq!((p.offset, p.total.map(NonZeroU16::get)), (0, Some(32)));
            assert_eq!((p.protocol, p.auth_len.map(NonZeroU8::get)), (2, Some(32)));
            assert_eq!((&p.bytes[..4], p.auth), (&b"abc\0"[..], [0x5a; 32]));
        }
        let p = admission(&[0xa2, 0x01, 0x18, 0x40, 0x03, 0x18, 0x21], 3).unwrap();
        assert!(matches!(p.operation, Operation::Get(64)));
        assert_eq!((p.offset, p.total), (33, None));
        assert_eq!((p.protocol, p.auth_len), (0, None));
    }

    #[test]
    fn failed_upload_binding_aborts_before_hash_initialization() {
        let mut params = admission(b"\xa3\x02\x41x\x03\x00\x04\x11", 0).unwrap();
        let mut storage = Records::default();
        storage.fail_bind = true;
        let mut session = Session::new();
        let memory = canokey_platform_api::default_memory();
        let mut backing = SessionWorkspace::new();
        let mut workspace = backing.classic_with(&memory);
        let mut crypto = Records::default();
        let mut device = Records::default();
        let mut p = Platform::new(&mut storage, &mut crypto, &mut device, &memory);
        assert_eq!(
            session.large_blob(&mut params, &mut workspace, &mut p),
            Err(Status::LargeBlobFull)
        );
        session.abort_blob(&mut p);
        assert_eq!(p.storage.aborts, 1);
    }

    #[test]
    fn out_of_order_fragment_preserves_staged_prefix() {
        let mut parser = Parser::new();
        parser.consume(b"\xa2\x02\x41x\x03\x04");
        let Ok(Command::LargeBlob(mut params)) = parser.finish() else {
            panic!("valid noninitial Set fragment");
        };
        assert_eq!(parser.finish().err(), Some(Status::InvalidParameter));
        let mut storage = Records::default();
        storage.stage_begin().unwrap();
        storage
            .stage_target(Record::CtapLargeBlob, Some(3))
            .unwrap();
        storage.stage_append(b"abc").unwrap();
        let mut session = Session::new();
        session.upload.state = UploadState::TokenBound;
        session.upload.length = 17;
        session.upload.next = 3;
        let memory = canokey_platform_api::default_memory();
        let mut backing = SessionWorkspace::new();
        let mut workspace = backing.classic_with(&memory);
        let mut p = Platform::<canokey_platform_api::BackendTypes<_, _, _, _>> {
            storage: &mut storage,
            crypto: &mut Records::default(),
            device: &mut Records::default(),
            memory: &memory,
        };
        assert_eq!(
            session.large_blob(&mut params, &mut workspace, &mut p),
            Err(Status::InvalidSequence)
        );
        assert!(session.upload.token_bound());
        assert_eq!(session.upload.next, 3);
        assert_eq!(p.storage.stage, b"abc");
    }
}

#[test]
fn budget_rejection_maps_to_large_blob_full() {
    use crate::platform_api::StorageError;
    assert_eq!(stage_status(StorageError::NoSpace) as u8, 0x18);
    assert_eq!(stage_status(StorageError::Uncertain), Status::Other);
}
