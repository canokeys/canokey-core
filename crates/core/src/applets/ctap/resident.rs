// SPDX-License-Identifier: Apache-2.0
//! Four logical credentials share one atomically published record.
use super::{
    Status,
    credential::{ID_BYTES, Id},
    credential_request::Parameters,
    crypto::equal,
};
use crate::platform_api::{Platform, Record, StorageError};
use canokey_platform_api::Storage as _;

#[cfg(test)]
use canokey_ctap::resident::group::FORMAT as GROUP_FORMAT;
use canokey_ctap::resident::group::{self, member_length};
use canokey_ctap::resident::group::{HEADER_BYTES as GROUP_HEADER, MEMBERS as GROUP_MEMBERS};
pub(super) use canokey_ctap::resident::{
    FIXED_BYTES, LARGE_BLOB_KEY, LARGE_BLOB_KEY_BYTES, MAX_BYTES, RESIDENT, RP_DISPLAY_BYTES,
    RP_HASH_BYTES,
};
const _: () = assert!(Record::CTAP_GROUP_MEMBERS as usize == GROUP_MEMBERS);
pub(super) const COPY_BYTES: usize = (GROUP_MEMBERS - 1) * MAX_BYTES;

fn group_header(
    record: Record,
    header: &mut [u8; GROUP_HEADER],
    p: &mut Platform<'_, impl crate::platform_api::Backends>,
) -> Result<(), Status> {
    *header = group::empty();
    let size = match p.storage.size(record) {
        Ok(n) => n,
        Err(StorageError::Missing) => return Ok(()),
        Err(_) => return Err(Status::Other),
    };
    p.storage
        .read_at(record, 0, header)
        .map_err(|_| Status::Other)?;
    group::validate(header, size as usize).map_err(|_| Status::Other)
}

/// Buffer up to three unchanged members before atomically publishing the group.
/// The caller lends unused key workspace; no member-sized stack cache is added.
pub(super) fn replace(
    index: u8,
    value: &[u8],
    copy: &mut [u8; COPY_BYTES],
    p: &mut Platform<'_, impl crate::platform_api::Backends>,
) -> Result<(), Status> {
    update(index, value, copy, true, p).map(|_| ())
}

/// Both management and registration use the same admission and peer owner.
/// Registration leaves a complete stage; management publishes synchronously.
#[inline(never)]
fn update(
    index: u8,
    value: &[u8],
    copy: &mut [u8; COPY_BYTES],
    publish: bool,
    p: &mut Platform<'_, impl crate::platform_api::Backends>,
) -> Result<Record, Status> {
    let record = Record::ctap_group(index / Record::CTAP_GROUP_MEMBERS).ok_or(Status::Other)?;
    if !value.is_empty() {
        if value.len() > MAX_BYTES {
            return Err(Status::Other);
        }
        decode(value)?;
    }
    // The key workspace is exclusively scratch until this synchronous update
    // returns. Every exit after admission wipes the complete peer reservation.
    let mut reservation = canokey_ctap::workspace::Reservation::new(copy, p.memory);
    let copy = reservation.bytes();
    let result = (|| {
        let mut header = [0x00; GROUP_HEADER];
        group_header(record, &mut header, p)?;
        let member = usize::from(index % Record::CTAP_GROUP_MEMBERS);
        let mut backend = ResidentUpdate {
            record,
            platform: p,
        };
        if publish {
            group::update::replace(header, member, value, copy, &mut backend)?;
        } else {
            group::update::stage(header, member, value, copy, &mut backend)?;
        }
        Ok(record)
    })();
    drop(reservation);
    result
}

pub(super) fn space_status(error: StorageError) -> Status {
    if error == StorageError::NoSpace {
        Status::KeyStoreFull
    } else {
        Status::Other
    }
}

// The batch writer leases the shared file cache. Buffer unchanged peers first.
struct ResidentUpdate<'a, 'p, B: crate::platform_api::Backends> {
    record: Record,
    platform: &'a mut Platform<'p, B>,
}
impl<B: crate::platform_api::Backends> group::update::Backend for ResidentUpdate<'_, '_, B> {
    type Error = Status;
    const BUFFER_PEERS: bool = true;
    const VALIDATE_PATCH_PEERS: bool = false;
    fn invalid_record(&self) -> Status {
        Status::Other
    }
    fn read(&mut self, offset: usize, out: &mut [u8]) -> Result<(), Status> {
        self.platform
            .storage
            .read_at(self.record, offset as u32, out)
            .map_err(|_| Status::Other)
    }
    fn prepare(&mut self, _: usize) -> Result<(), Status> {
        Ok(())
    }
    fn patch(&mut self, offset: usize, value: &[u8]) -> Result<(), Status> {
        self.platform
            .storage
            .replace_at(self.record, offset as u32, value)
            .map_err(space_status)
    }
    fn remove(&mut self) -> Result<(), Status> {
        self.platform
            .storage
            .remove(self.record)
            .map_err(|_| Status::Other)
    }
    fn stage_begin(&mut self) -> Result<(), Status> {
        self.platform
            .storage
            .stage_begin()
            .map_err(|_| Status::Other)?;
        self.platform
            .storage
            .stage_target(self.record, None)
            .map_err(space_status)
    }
    fn stage_append(&mut self, value: &[u8]) -> Result<(), Status> {
        self.platform
            .storage
            .stage_append(value)
            .map_err(space_status)
    }
    fn stage_parts(&mut self, parts: &[&[u8]]) -> Result<(), Status> {
        self.platform
            .storage
            .stage_parts(self.record, parts)
            .map_err(space_status)
    }
    fn stage_commit(&mut self) -> Result<(), Status> {
        super::check_cancel(self.platform.device)?;
        self.platform
            .storage
            .stage_commit(self.record)
            .map_err(space_status)
    }
    fn stage_abort(&mut self) {
        self.platform.storage.stage_abort();
    }
}

use canokey_ctap::resident::scan;

pub(super) use canokey_ctap::resident::{Entry, display_rp, encode_tail, text_prefix};

pub(super) fn decode(bytes: &[u8]) -> Result<Entry<'_>, Status> {
    Entry::decode(bytes).map_err(|_| Status::Other)
}

pub(super) fn load(
    index: u8,
    out: &mut [u8],
    p: &mut Platform<'_, impl crate::platform_api::Backends>,
) -> Result<Option<usize>, Status> {
    let record = Record::ctap_group(index / Record::CTAP_GROUP_MEMBERS).ok_or(Status::Other)?;
    let mut header = [0; GROUP_HEADER];
    group_header(record, &mut header, p)?;
    load_member(index, record, &header, out, p)
}
#[inline(never)]
fn load_member(
    index: u8,
    record: Record,
    header: &[u8; GROUP_HEADER],
    out: &mut [u8],
    p: &mut Platform<'_, impl crate::platform_api::Backends>,
) -> Result<Option<usize>, Status> {
    let member = usize::from(index % Record::CTAP_GROUP_MEMBERS);
    let n = member_length(header, member);
    if n == 0 {
        return Ok(None);
    }
    let offset = group::member_offset(header, member);
    p.storage
        .read_at(record, offset as u32, &mut out[..n])
        .map_err(|_| Status::Other)?;
    Ok(Some(n))
}
/// Validated group metadata for one synchronous read-only scan only.
/// Drop before mutations, crypto, progress callbacks or returning a response.
pub(super) struct Scan {
    group: u8,
    header: [u8; GROUP_HEADER],
}
impl Scan {
    pub const fn new() -> Self {
        Self {
            group: Record::CTAP_CREDENTIALS,
            header: [0; GROUP_HEADER],
        }
    }
    pub fn load(
        &mut self,
        index: u8,
        out: &mut [u8],
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<Option<usize>, Status> {
        let group = index / Record::CTAP_GROUP_MEMBERS;
        let record = Record::ctap_group(group).ok_or(Status::Other)?;
        if self.group != group {
            // A failed read may partially overwrite the header; never retain
            // the previous group's cache tag across that failure.
            self.group = Record::CTAP_CREDENTIALS;
            group_header(record, &mut self.header, p)?;
            self.group = group;
        }
        load_member(index, record, &self.header, out, p)
    }
    pub fn read<'a>(
        &mut self,
        index: u8,
        out: &'a mut [u8],
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<Option<(usize, Entry<'a>)>, Status> {
        decode_loaded(self.load(index, out, p)?, out)
    }
    /// Descending discovery shared by initial counting and getNextAssertion.
    /// The cursor excludes the last returned slot, preserving legacy ordering.
    #[inline(never)]
    pub(super) fn discover(
        &mut self,
        next: &mut u8,
        rp: &[u8; RP_HASH_BYTES],
        uv: bool,
        out: &mut [u8],
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<Option<(u8, Id)>, Status> {
        scan::descending(next, |index| {
            Ok(self.read(index, out, p)?.and_then(|(_, entry)| {
                (entry.rp_hash == rp
                    && (uv || entry.id[1] & super::credential::CRED_PROTECT_MASK == 1))
                    .then_some(*entry.id)
            }))
        })
    }
}
/// Load and validate one occupied resident slot without copying its fields.
#[inline(never)]
pub(super) fn read<'a>(
    index: u8,
    out: &'a mut [u8],
    p: &mut Platform<'_, impl crate::platform_api::Backends>,
) -> Result<Option<(usize, Entry<'a>)>, Status> {
    decode_loaded(load(index, out, p)?, out)
}
#[inline(never)]
fn decode_loaded(length: Option<usize>, out: &[u8]) -> Result<Option<(usize, Entry<'_>)>, Status> {
    let Some(n) = length else {
        return Ok(None);
    };
    Ok(Some((n, decode(&out[..n])?)))
}
pub(super) fn prepare(
    params: &Parameters,
    id: &Id,
    rp_hash: &[u8; RP_HASH_BYTES],
    blob_key: Option<&[u8; LARGE_BLOB_KEY_BYTES]>,
    out: &mut [u8],
    copy: &mut [u8; COPY_BYTES],
    p: &mut Platform<'_, impl crate::platform_api::Backends>,
) -> Result<Record, Status> {
    let mut reservation =
        canokey_ctap::workspace::Reservation::new(&mut out[..MAX_BYTES], p.memory);
    let out = reservation.bytes();
    let mut scan = Scan::new();
    let slot = scan::replacement(Record::CTAP_CREDENTIALS, |index| {
        Ok::<_, Status>(scan.read(index, out, p)?.map(|(_, entry)| {
            equal(entry.rp_hash, rp_hash) && equal(entry.user, &params.user[..params.user_len])
        }))
    })?
    .ok_or(Status::KeyStoreFull)?;
    out[..ID_BYTES].copy_from_slice(id);
    out[ID_BYTES..FIXED_BYTES].copy_from_slice(rp_hash);
    let at = FIXED_BYTES;
    let mut display = [0; RP_DISPLAY_BYTES];
    let n = encode_tail(
        &mut out[at..],
        &[
            display_rp(&params.rp[..params.rp_len], &mut display),
            &params.user[..params.user_len],
            &params.name[..params.name_len],
            &params.display[..params.display_len],
            &params.cred_blob[..params
                .cred_blob_len
                .filter(|&n| n <= params.cred_blob.len())
                .unwrap_or(0)],
        ],
        blob_key,
    );
    let value = &out[..at + n];
    update(slot, value, copy, false, p)
}

pub(super) fn find(
    id: &Id,
    rp_hash: &[u8; RP_HASH_BYTES],
    out: &mut [u8],
    p: &mut Platform<'_, impl crate::platform_api::Backends>,
) -> Result<Option<(u8, usize)>, Status> {
    let mut scan = Scan::new();
    scan::ascending(0, Record::CTAP_CREDENTIALS, |index| {
        Ok(scan.read(index, out, p)?.and_then(|(length, entry)| {
            (equal(entry.id, id) && equal(entry.rp_hash, rp_hash)).then_some(length)
        }))
    })
}

pub(super) fn count(
    buffer: &mut [u8; crate::platform_api::key_layout::SIZE],
    out: &mut [u8],
    p: &mut Platform<'_, impl crate::platform_api::Backends>,
) -> Result<u8, Status> {
    // GetInfo lends the idle key workspace for a group read. Only the last
    // member of a large group can extend beyond this buffer.
    const { assert!(GROUP_HEADER + COPY_BYTES <= crate::platform_api::key_layout::SIZE) };
    let mut reservation = canokey_ctap::workspace::Reservation::new(buffer, p.memory);
    let buffer = reservation.bytes();
    let mut spill = canokey_ctap::workspace::Reservation::new(&mut out[..MAX_BYTES], p.memory);
    let mut sizes = [0; Record::CTAP_GROUPS as usize];
    p.storage
        .record_sizes(Record::CTAP_GROUP_BASE, &mut sizes)
        .map_err(|_| Status::Other)?;
    let mut count = 0;
    for index in 0..Record::CTAP_GROUPS {
        let size = sizes[usize::from(index)];
        if size == canokey_platform_api::RECORD_ABSENT {
            continue;
        }
        let record = Record::ctap_group(index).ok_or(Status::Other)?;
        let size = size as usize;
        if !(GROUP_HEADER..=group::MAX_GROUP_BYTES).contains(&size) {
            return Err(Status::Other);
        }
        let prefix = buffer.len().min(size);
        let bytes = &mut buffer[..prefix];
        p.storage
            .read_at(record, 0, bytes)
            .map_err(|_| Status::Other)?;
        let header = bytes[..GROUP_HEADER].try_into().unwrap();
        group::validate(header, size).map_err(|_| Status::Other)?;
        let mut offset = GROUP_HEADER;
        for member in 0..GROUP_MEMBERS {
            let length = member_length(header, member);
            if length == 0 {
                continue;
            }
            let end = offset + length;
            let entry = if let Some(entry) = bytes.get(offset..end) {
                entry
            } else {
                let entry = &mut spill.bytes()[..length];
                let (loaded, missing) = entry.split_at_mut(prefix - offset);
                loaded.copy_from_slice(&bytes[offset..]);
                p.storage
                    .read_at(record, prefix as u32, missing)
                    .map_err(|_| Status::Other)?;
                entry
            };
            decode(entry)?;
            count += 1;
            offset = end;
        }
    }
    Ok(count)
}

/// Small getNextAssertion cursor, not another request or key workspace.
pub(super) struct Assertion {
    pub rp: [u8; 32],
    pub client_hash: [u8; 32],
    pub next: u8,
    pub remaining: u8,
    pub uv: bool,
    pub up: bool,
    pub get_cred_blob: bool,
    pub get_large_blob_key: bool,
    pub third_party_payment: bool,
    pub hmac: super::hmac_secret::Prepared,
    pub continuation: canokey_ctap::session::IdleWindow<()>,
}
impl Assertion {
    pub const fn new() -> Self {
        Self {
            rp: [0; 32],
            client_hash: [0; 32],
            next: 0,
            remaining: 0,
            uv: false,
            up: false,
            get_cred_blob: false,
            get_large_blob_key: false,
            third_party_payment: false,
            hmac: super::hmac_secret::Prepared::new(),
            continuation: canokey_ctap::session::IdleWindow::new(()),
        }
    }
    #[inline(never)]
    pub fn clear(&mut self, memory: &(impl crate::platform_api::Memory + ?Sized)) {
        self.remaining = 0;
        self.hmac.clear(memory);
        memory.wipe(&mut self.client_hash);
    }
}

#[cfg(test)]
pub(super) mod tests {
    extern crate std;
    use super::*;

    const HEADER: usize = ID_BYTES + 32;
    // Binary user/blob fields deliberately contain non-UTF-8 bytes.
    const FIELDS: &[u8] = b"\x01r\x01\xff\x02\xc3\xa9\x04\xf0\x9f\x94\x91\x01\xfe";

    fn record() -> [u8; MAX_BYTES] {
        let mut bytes = [0; MAX_BYTES];
        bytes[1] = RESIDENT;
        bytes[HEADER..HEADER + FIELDS.len()].copy_from_slice(FIELDS);
        bytes
    }

    use crate::platform_api::{Crypto, CryptoError, Device, Storage};
    use std::vec::Vec;

    #[derive(Default)]
    pub(crate) struct Records {
        pub records: Vec<(u8, Vec<u8>)>,
        pub fail: Option<StorageError>,
        pub size_calls: usize,
        pub read_calls: usize,
        pub read_bytes: usize,
        pub mutations: usize,
        pub aborts: usize,
        pub fail_bind: bool,
        pub patch_bytes: usize,
        pub(crate) stage: Vec<u8>,
        stage_open: bool,
        stage_record: Option<Record>,
        fail_mutation: Option<usize>,
        commit_then_fail: bool,
    }
    impl Records {
        fn mutation(&mut self) -> Result<(), StorageError> {
            self.mutations += 1;
            if self.fail_mutation == Some(self.mutations) {
                Err(StorageError::Uncertain)
            } else {
                Ok(())
            }
        }
        fn publish(&mut self, id: Record, bytes: &[u8]) {
            self.records
                .retain(|(index, _)| Record::ctap_group(*index / 4) != Some(id));
            // This fixture publishes only complete group records from the writer.
            let header: &[u8; GROUP_HEADER] = bytes[..GROUP_HEADER].try_into().unwrap();
            let mut at = GROUP_HEADER;
            for member in 0..GROUP_MEMBERS {
                let n = member_length(header, member);
                if n != 0 {
                    let group = id.id() - Record::CTAP_GROUP_BASE;
                    self.records
                        .push((group * 4 + member as u8, bytes[at..at + n].to_vec()));
                }
                at += n;
            }
            assert_eq!(at, bytes.len());
        }
        fn group(&self, id: Record) -> Result<Vec<u8>, StorageError> {
            if let Some(error) = self.fail {
                return Err(error);
            }
            let mut header = [0; GROUP_HEADER];
            header[..4].copy_from_slice(GROUP_FORMAT);
            let mut body = Vec::new();
            for member in 0..4 {
                if let Some((_, bytes)) = self.records.iter().find(|(index, _)| {
                    Record::ctap_group(*index / 4) == Some(id) && usize::from(*index % 4) == member
                }) {
                    header[4 + member * 2..6 + member * 2]
                        .copy_from_slice(&(bytes.len() as u16).to_be_bytes());
                    body.extend_from_slice(bytes);
                }
            }
            if body.is_empty() {
                return Err(StorageError::Missing);
            }
            let mut bytes = header.to_vec();
            bytes.extend(body);
            Ok(bytes)
        }
    }
    impl Storage for Records {
        fn load(&mut self, id: Record, out: &mut [u8]) -> Result<usize, StorageError> {
            let bytes = self.group(id)?;
            out[..bytes.len()].copy_from_slice(&bytes);
            Ok(bytes.len())
        }
        fn size(&mut self, id: Record) -> Result<u32, StorageError> {
            assert!(!self.stage_open, "read closes the staging cache lease");
            self.size_calls += 1;
            Ok(self.group(id)?.len() as u32)
        }
        fn read_at(&mut self, id: Record, at: u32, out: &mut [u8]) -> Result<(), StorageError> {
            assert!(!self.stage_open, "read closes the staging cache lease");
            self.read_calls += 1;
            self.read_bytes += out.len();
            let bytes = self.group(id)?;
            let at = at as usize;
            let value = bytes
                .get(at..at + out.len())
                .ok_or(StorageError::Unavailable)?;
            out.copy_from_slice(value);
            Ok(())
        }
        fn replace_at(
            &mut self,
            id: Record,
            offset: u32,
            value: &[u8],
        ) -> Result<(), StorageError> {
            self.mutation()?;
            let mut bytes = self.group(id)?;
            bytes[offset as usize..offset as usize + value.len()].copy_from_slice(value);
            self.publish(id, &bytes);
            self.patch_bytes += value.len();
            Ok(())
        }
        fn stage_begin(&mut self) -> Result<(), StorageError> {
            self.mutation()?;
            self.stage.clear();
            self.stage_open = true;
            self.stage_record = None;
            Ok(())
        }
        fn stage_target(&mut self, record: Record, _: Option<u32>) -> Result<(), StorageError> {
            assert!(self.stage_open);
            if self.fail_bind {
                return Err(StorageError::NoSpace);
            }
            self.stage_record = Some(record);
            Ok(())
        }
        fn stage_append(&mut self, bytes: &[u8]) -> Result<(), StorageError> {
            self.mutation()?;
            assert!(self.stage_open);
            assert!(bytes.is_empty() || self.stage_record.is_some());
            self.stage.extend_from_slice(bytes);
            Ok(())
        }
        fn stage_commit(&mut self, id: Record) -> Result<(), StorageError> {
            self.mutation()?;
            assert_eq!(self.stage_record.take(), Some(id));
            let bytes = self.stage.clone();
            self.publish(id, &bytes);
            self.stage_open = false;
            if self.commit_then_fail {
                Err(StorageError::Uncertain)
            } else {
                Ok(())
            }
        }
        fn stage_abort(&mut self) {
            self.aborts += 1;
            self.stage_open = false;
            self.stage.clear();
        }
        fn remove(&mut self, id: Record) -> Result<(), StorageError> {
            self.mutation()?;
            self.records
                .retain(|(index, _)| Record::ctap_group(*index / 4) != Some(id));
            Ok(())
        }
        fn replace(&mut self, _: Record, _: &[u8]) -> Result<(), StorageError> {
            unreachable!()
        }
    }
    impl Crypto for Records {
        canokey_platform_api::unsupported_crypto!(
            hmac_sha1,
            p384_sign,
            sha256,
            aes256_cbc,
            digest,
            stream,
            rewind_public,
            aes192,
            key_operation
        );
        fn mac(&mut self, _: u8, _: &[u8], _: &[u8], _: &mut [u8; 64]) -> Result<(), CryptoError> {
            unreachable!()
        }
        fn random(&mut self, _: &mut [u8]) -> Result<(), CryptoError> {
            unreachable!()
        }
    }
    impl Device for Records {
        fn progress(&mut self) -> bool {
            true
        }
        fn now(&mut self) -> u32 {
            0
        }
        fn serial(&mut self, _: &mut [u8; 4]) {
            unreachable!()
        }
        fn touched(&mut self) -> bool {
            false
        }
        fn led(&mut self, _: bool) {}
    }
    pub(crate) fn resident(index: u8, rp: u8, protection: u8) -> (u8, Vec<u8>) {
        let mut bytes = record()[..HEADER + FIELDS.len()].to_vec();
        bytes[1] |= protection;
        bytes[2] = index;
        bytes[ID_BYTES..HEADER].fill(rp);
        (index, bytes)
    }

    #[test]
    fn replacements_skip_identical_data_and_patch_only_the_target() {
        let mut storage = Records {
            records: (0..4).map(|i| resident(i, 7, 1)).collect(),
            ..Records::default()
        };
        let mut p = Platform::<canokey_platform_api::BackendTypes<_, _, _, _>> {
            storage: &mut storage,
            crypto: &mut Records::default(),
            device: &mut Records::default(),
            memory: &canokey_platform_api::default_memory(),
        };
        let mut copy = [0xa5; COPY_BYTES];
        let mut value = resident(2, 7, 1).1;
        replace(2, &value, &mut copy, &mut p).unwrap();
        assert_eq!(p.storage.mutations, 0);
        assert!(copy.iter().all(|&b| b == 0));
        // Change one nonce byte without moving the CTG2 member boundaries.
        value[3] = 0x7a;
        replace(2, &value, &mut copy, &mut p).unwrap();
        assert_eq!(p.storage.mutations, 1);
        assert_eq!(p.storage.patch_bytes, value.len());
        assert_eq!(read(2, &mut copy, &mut p).unwrap().unwrap().1.id[3], 0x7a);
        for i in [0, 1, 3] {
            assert_eq!(read(i, &mut copy, &mut p).unwrap().unwrap().1.id[2], i);
        }
    }

    #[test]
    fn read_and_patch_failures_do_not_mutate_the_staging_file() {
        for read_failure in [false, true] {
            let mut storage = Records {
                records: std::vec![resident(0, 7, 1)],
                ..Records::default()
            };
            storage.fail = read_failure.then_some(StorageError::Unavailable);
            storage.fail_mutation = (!read_failure).then_some(1);
            let mut value = resident(0, 7, 1).1;
            value[3] = 0x7a;
            let mut copy = [0xa5; COPY_BYTES];
            let mut p = Platform::<canokey_platform_api::BackendTypes<_, _, _, _>> {
                storage: &mut storage,
                crypto: &mut Records::default(),
                device: &mut Records::default(),
                memory: &canokey_platform_api::default_memory(),
            };
            assert_eq!(replace(0, &value, &mut copy, &mut p), Err(Status::Other));
            assert_eq!(p.storage.aborts, 0);
            assert_eq!(p.storage.mutations, usize::from(!read_failure));
            assert!(copy.iter().all(|&b| b == 0));
        }
    }

    #[test]
    fn maximum_group_rewrites_buffer_peers_before_staging_and_preserve_slots() {
        for target in 0..4 {
            for delete in [false, true] {
                let mut storage = Records::default();
                for index in 0..4 {
                    let mut bytes = [0; MAX_BYTES];
                    bytes[1] = RESIDENT | LARGE_BLOB_KEY;
                    bytes[2] = index;
                    encode_tail(
                        &mut bytes[HEADER..],
                        &[
                            &[b'r'; 32],
                            &[index; 64],
                            &[b'n'; 64],
                            &[b'd'; 64],
                            &[0xfe; 32],
                        ],
                        Some(&[index; LARGE_BLOB_KEY_BYTES]),
                    );
                    storage.records.push((index, bytes.to_vec()));
                }
                let original = storage.records.clone();
                let value = if delete {
                    Vec::new()
                } else {
                    resident(target, 7, 1).1
                };
                let mut copy = [0xa5; COPY_BYTES];
                let mut p = Platform::<canokey_platform_api::BackendTypes<_, _, _, _>> {
                    storage: &mut storage,
                    crypto: &mut Records::default(),
                    device: &mut Records::default(),
                    memory: &canokey_platform_api::default_memory(),
                };
                replace(target, &value, &mut copy, &mut p).unwrap();
                assert!(!p.storage.stage_open);
                assert!(copy.iter().all(|&b| b == 0));
                for (index, bytes) in original {
                    let loaded = load(index, &mut copy, &mut p).unwrap();
                    if index == target && delete {
                        assert!(loaded.is_none());
                    } else {
                        let expected = if index == target { &value } else { &bytes };
                        assert_eq!(&copy[..loaded.unwrap()], expected);
                    }
                }
            }
        }
    }

    #[test]
    fn failed_group_publication_is_reported_and_scratch_is_erased() {
        // begin, header, prefix, replacement, suffix, publish: every mutation boundary.
        for fault in 1..=7 {
            let original: Vec<_> = (0..4).map(|i| resident(i, 7, 1)).collect();
            let mut storage = Records {
                records: original.clone(),
                fail_mutation: Some(fault),
                commit_then_fail: fault == 7,
                ..Records::default()
            };
            let mut value = resident(1, 7, 1).1;
            value.pop();
            *value.last_mut().unwrap() = 0; // Empty optional blob, valid shorter record.
            let mut copy = [0xa5; COPY_BYTES];
            let mut p = Platform::<canokey_platform_api::BackendTypes<_, _, _, _>> {
                storage: &mut storage,
                crypto: &mut Records::default(),
                device: &mut Records::default(),
                memory: &canokey_platform_api::default_memory(),
            };
            assert_eq!(replace(1, &value, &mut copy, &mut p), Err(Status::Other));
            assert!(copy.iter().all(|&b| b == 0));
            assert!(!p.storage.stage_open);
            if fault < 7 {
                assert_eq!(p.storage.records, original);
            } else {
                assert_eq!(
                    p.storage.records.iter().find(|(i, _)| *i == 1).unwrap().1,
                    value
                );
            }
        }
    }

    #[test]
    fn grouped_scan_halves_full_store_calls_without_changing_slot_data() {
        for cached in [false, true] {
            let mut storage = Records {
                records: (0..Record::CTAP_CREDENTIALS)
                    .map(|index| resident(index, index % 7, 1))
                    .collect(),
                ..Records::default()
            };
            let mut p = Platform::<canokey_platform_api::BackendTypes<_, _, _, _>> {
                storage: &mut storage,
                crypto: &mut Records::default(),
                device: &mut Records::default(),
                memory: &canokey_platform_api::default_memory(),
            };
            let mut out = [0; MAX_BYTES];
            let mut scan = Scan::new();
            for index in 0..Record::CTAP_CREDENTIALS {
                let (_, entry) = if cached {
                    scan.read(index, &mut out, &mut p)
                } else {
                    read(index, &mut out, &mut p)
                }
                .unwrap()
                .unwrap();
                assert_eq!(entry.id[2], index);
                assert_eq!(entry.rp_hash, &[index % 7; RP_HASH_BYTES]);
            }
            let groups = usize::from(Record::CTAP_CREDENTIALS / Record::CTAP_GROUP_MEMBERS);
            let slots = usize::from(Record::CTAP_CREDENTIALS);
            assert_eq!(p.storage.size_calls, if cached { groups } else { slots });
            assert_eq!(
                p.storage.read_calls,
                if cached { groups + slots } else { 2 * slots }
            );
        }
    }

    #[test]
    fn grouped_scan_refreshes_between_requests_and_propagates_read_errors() {
        let mut storage = Records {
            records: std::vec![resident(0, 7, 1), resident(1, 8, 1)],
            ..Records::default()
        };
        let mut p = Platform::<canokey_platform_api::BackendTypes<_, _, _, _>> {
            storage: &mut storage,
            crypto: &mut Records::default(),
            device: &mut Records::default(),
            memory: &canokey_platform_api::default_memory(),
        };
        let mut out = [0; MAX_BYTES];
        let mut scan = Scan::new();
        assert_eq!(
            scan.read(0, &mut out, &mut p).unwrap().unwrap().1.rp_hash,
            &[7; RP_HASH_BYTES]
        );
        p.storage.fail = Some(StorageError::Unavailable);
        assert!(matches!(scan.read(1, &mut out, &mut p), Err(Status::Other)));
        assert!(matches!(scan.read(4, &mut out, &mut p), Err(Status::Other)));
        p.storage.fail = None;
        // A failed switch must invalidate the old tag even if its header was
        // overwritten before the error. Reusing this scan must reload group 0.
        assert_eq!(
            scan.read(0, &mut out, &mut p).unwrap().unwrap().1.rp_hash,
            &[7; RP_HASH_BYTES]
        );
        drop(scan);
        p.storage.fail = None;
        p.storage.records.clear();
        let mut scan = Scan::new();
        assert!(scan.read(0, &mut out, &mut p).unwrap().is_none());
        drop(scan);
        p.storage.records.push(resident(0, 9, 1));
        let mut scan = Scan::new();
        assert_eq!(
            scan.read(0, &mut out, &mut p).unwrap().unwrap().1.rp_hash,
            &[9; RP_HASH_BYTES]
        );
        drop(scan);
        p.storage.records[0].1.truncate(HEADER);
        assert!(matches!(
            Scan::new().read(0, &mut out, &mut p),
            Err(Status::Other)
        ));
    }

    #[test]
    fn discovery_preserves_descending_slots_rp_and_uv_filters() {
        let mut storage = Records {
            records: std::vec![
                resident(1, 7, 1),
                resident(4, 7, 3),
                resident(7, 8, 1),
                resident(99, 7, 1)
            ],
            ..Records::default()
        };
        let mut p = Platform::<canokey_platform_api::BackendTypes<_, _, _, _>> {
            storage: &mut storage,
            crypto: &mut Records::default(),
            device: &mut Records::default(),
            memory: &canokey_platform_api::default_memory(),
        };
        let mut out = [0; MAX_BYTES];
        let mut buffer = [0xa5; crate::platform_api::key_layout::SIZE];
        assert_eq!(count(&mut buffer, &mut out, &mut p), Ok(4));
        assert_eq!(p.storage.size_calls, usize::from(Record::CTAP_GROUPS));
        assert_eq!(p.storage.read_calls, 3);
        assert!(buffer.iter().all(|&byte| byte == 0));
        for uv in [false, true] {
            let mut next = Record::CTAP_CREDENTIALS;
            let mut found = Vec::new();
            let mut scan = Scan::new();
            let size_calls = p.storage.size_calls;
            let read_calls = p.storage.read_calls;
            while let Some((index, id)) = scan
                .discover(&mut next, &[7; 32], uv, &mut out, &mut p)
                .unwrap()
            {
                assert_eq!(id[2], index);
                found.push(index);
            }
            assert_eq!(
                p.storage.size_calls - size_calls,
                usize::from(Record::CTAP_GROUPS)
            );
            // Three occupied group headers and four credential bodies.
            assert_eq!(p.storage.read_calls - read_calls, 3 + 4);
            assert_eq!(
                found,
                if uv {
                    std::vec![99, 4, 1]
                } else {
                    std::vec![99, 1]
                }
            );
            assert!(
                scan.discover(&mut next, &[7; 32], uv, &mut out, &mut p)
                    .unwrap()
                    .is_none()
            );
        }
    }

    #[test]
    fn capacity_scan_reads_large_groups_in_two_reads_and_validates_last_member() {
        let mut member = record();
        member[1] |= LARGE_BLOB_KEY;
        let n = encode_tail(
            &mut member[HEADER..],
            &[
                &[b'r'; 32],
                &[0xff; 64],
                &[b'n'; 64],
                &[b'd'; 64],
                &[0xfe; 32],
            ],
            Some(&[0xab; LARGE_BLOB_KEY_BYTES]),
        );
        assert_eq!(HEADER + n, MAX_BYTES);
        let mut storage = Records {
            records: (0..Record::CTAP_GROUP_MEMBERS)
                .map(|index| (index, member.to_vec()))
                .collect(),
            ..Records::default()
        };
        let mut p = Platform::<canokey_platform_api::BackendTypes<_, _, _, _>> {
            storage: &mut storage,
            crypto: &mut Records::default(),
            device: &mut Records::default(),
            memory: &canokey_platform_api::default_memory(),
        };
        let mut buffer = [0xa5; crate::platform_api::key_layout::SIZE];
        let mut out = [0; MAX_BYTES];
        assert!(group::MAX_GROUP_BYTES > buffer.len());
        assert_eq!(
            count(&mut buffer, &mut out, &mut p),
            Ok(Record::CTAP_GROUP_MEMBERS)
        );
        assert_eq!(p.storage.read_calls, 2);
        assert_eq!(p.storage.read_bytes, group::MAX_GROUP_BYTES);
        p.storage.records.last_mut().unwrap().1[1] = 0;
        assert_eq!(count(&mut buffer, &mut out, &mut p), Err(Status::Other));
        assert!(buffer.iter().all(|&byte| byte == 0));
    }

    #[test]
    fn resident_reads_distinguish_empty_slots_corruption_and_io_failure() {
        let mut storage = Records {
            records: std::vec![resident(4, 7, 1)],
            ..Records::default()
        };
        let mut out = [0; MAX_BYTES];
        for case in 0..4 {
            if case == 1 {
                storage.records[0].1.truncate(HEADER);
            }
            if case == 2 {
                storage.fail = Some(StorageError::Unavailable);
            }
            if case == 3 {
                storage.fail = Some(StorageError::Uncertain);
            }
            let mut p = Platform::<canokey_platform_api::BackendTypes<_, _, _, _>> {
                storage: &mut storage,
                crypto: &mut Records::default(),
                device: &mut Records::default(),
                memory: &canokey_platform_api::default_memory(),
            };
            if case == 0 {
                assert!(read(0, &mut out, &mut p).unwrap().is_none());
                let (n, entry) = read(4, &mut out, &mut p).unwrap().unwrap();
                assert_eq!(n, HEADER + FIELDS.len());
                assert_eq!(entry.rp_hash, &[7; 32]);
            } else {
                assert!(matches!(read(4, &mut out, &mut p), Err(Status::Other)));
                let mut buffer = [0; crate::platform_api::key_layout::SIZE];
                assert_eq!(count(&mut buffer, &mut out, &mut p), Err(Status::Other));
            }
        }
    }

    #[test]
    fn stored_text_keeps_unicode_and_binary_fields_distinct() {
        for (rp, expected) in [
            ("example.com", "example.com"),
            (
                "myfidousingwebsite.hostingprovider.net",
                "…ngwebsite.hostingprovider.net",
            ),
            (
                "mygreatsite.hostingprovider.info",
                "mygreatsite.hostingprovider.info",
            ),
            (
                "otherprotocol://myfidousingwebsite.hostingprovider.net",
                "otherprotocol:…ingprovider.net",
            ),
            (
                "veryexcessivelylargeprotocolname://example.com",
                "veryexcessivelylargeprotocolname",
            ),
            ("界界界界界界界界界界界界", "…界界界界界界界界界"),
        ] {
            let mut out = [0; 32];
            assert_eq!(display_rp(rp.as_bytes(), &mut out), expected.as_bytes());
        }
        let bytes = record();
        let entry = decode(&bytes[..HEADER + FIELDS.len()]).unwrap();
        assert_eq!(entry.rp, "r");
        assert_eq!(entry.user, b"\xff");
        assert_eq!(entry.name, "é");
        assert_eq!(entry.display, "🔑");
        assert_eq!(entry.blob, b"\xfe");

        let mut out = [0xa5; MAX_BYTES];
        let n = encode_tail(
            &mut out,
            &[
                entry.rp.as_bytes(),
                entry.user,
                entry.name.as_bytes(),
                entry.display.as_bytes(),
                entry.blob,
            ],
            None,
        );
        assert_eq!(&out[..n], FIELDS);
        assert!(out[n..].iter().all(|&byte| byte == 0xa5));
    }

    #[test]
    fn malformed_stored_text_and_record_boundaries_are_rejected() {
        let bytes = record();
        let length = HEADER + FIELDS.len();
        for cut in 0..length {
            assert!(matches!(decode(&bytes[..cut]), Err(Status::Other)));
        }
        assert!(matches!(decode(&bytes[..length + 1]), Err(Status::Other)));
        for offset in [1, 5, 8] {
            let mut corrupt = bytes;
            corrupt[HEADER + offset] = 0xff;
            assert!(matches!(decode(&corrupt[..length]), Err(Status::Other)));
        }
        for (offset, invalid) in [(0, 33), (2, 65), (4, 65), (7, 65), (12, 33)] {
            let mut corrupt = bytes;
            corrupt[HEADER + offset] = invalid;
            assert!(matches!(decode(&corrupt[..length]), Err(Status::Other)));
        }
        let mut non_resident = bytes;
        non_resident[1] = 0;
        assert!(matches!(
            decode(&non_resident[..length]),
            Err(Status::Other)
        ));
    }

    #[test]
    fn record_fields_fit_at_all_capacity_limits() {
        let mut bytes = [0; MAX_BYTES];
        bytes[1] = RESIDENT | LARGE_BLOB_KEY;
        let n = encode_tail(
            &mut bytes[HEADER..],
            &[
                &[b'r'; 32],
                &[0xff; 64],
                &[b'n'; 64],
                &[b'd'; 64],
                &[0xfe; 32],
            ],
            Some(&[0xab; LARGE_BLOB_KEY_BYTES]),
        );
        assert_eq!(HEADER + n, MAX_BYTES);
        let entry = decode(&bytes).unwrap();
        assert_eq!(entry.rp, "r".repeat(32));
        assert_eq!(entry.user, &[0xff; 64]);
        assert_eq!(entry.name, "n".repeat(64));
        assert_eq!(entry.display, "d".repeat(64));
        assert_eq!(entry.blob, &[0xfe; 32]);
        assert_eq!(entry.blob_key, Some(&[0xab; LARGE_BLOB_KEY_BYTES]));
        assert!(decode(&bytes[..MAX_BYTES - 1]).is_err());
        bytes[1] = RESIDENT;
        assert!(decode(&bytes).is_err());

        // Empty optional fields remain valid, including after a Unicode prefix
        // is cut at a persistence limit in the middle of a code point.
        let n = encode_tail(
            &mut bytes[HEADER..],
            &[b"r", b"u", text_prefix(&"é".as_bytes()[..1]), b"", b""],
            None,
        );
        let entry = decode(&bytes[..HEADER + n]).unwrap();
        assert_eq!((entry.name, entry.display, entry.blob), ("", "", &b""[..]));
    }
}

#[test]
fn budget_rejection_maps_to_key_store_full() {
    assert_eq!(space_status(StorageError::NoSpace) as u8, 0x28);
    assert_eq!(space_status(StorageError::Uncertain), Status::Other);
}
