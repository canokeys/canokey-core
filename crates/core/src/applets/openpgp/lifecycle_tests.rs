// SPDX-License-Identifier: Apache-2.0
extern crate std;
use crate::{
    applets::openpgp::protocol::OpenPgp,
    platform_api::*,
    runtime::workspace::{SessionWorkspace, Workspace},
};
use canokey_protocol::{apdu::Header, response::StatusWord as Sw};
use std::collections::BTreeMap;
use std::vec::Vec;

#[derive(Default)]
struct Disk {
    records: BTreeMap<u8, Vec<u8>>,
    staged: Vec<u8>,
    reads: usize,
    writes: usize,
    fail_read: bool,
    fail_bind: bool,
    aborts: usize,
    fail_write: Option<Record>,
    applied: bool,
}
impl Disk {
    fn write(
        &mut self,
        id: Record,
        offset: usize,
        input: &[u8],
        truncate: bool,
    ) -> Result<(), StorageError> {
        self.writes += 1;
        let failed = self.fail_write == Some(id);
        if failed {
            self.fail_write = None;
        }
        if !failed || self.applied {
            let bytes = self.records.entry(id.id()).or_default();
            if truncate {
                bytes.clear();
            }
            bytes.resize(bytes.len().max(offset + input.len()), 0);
            bytes[offset..offset + input.len()].copy_from_slice(input);
        }
        if failed {
            Err(StorageError::Unavailable)
        } else {
            Ok(())
        }
    }
}
impl Storage for Disk {
    fn size(&mut self, id: Record) -> Result<u32, StorageError> {
        self.records
            .get(&id.id())
            .map(|b| b.len() as u32)
            .ok_or(StorageError::Missing)
    }
    fn stage_begin(&mut self) -> Result<(), StorageError> {
        self.staged.clear();
        Ok(())
    }
    fn stage_target(&mut self, _: Record, _: Option<u32>) -> Result<(), StorageError> {
        if self.fail_bind {
            return Err(StorageError::NoSpace);
        }
        Ok(())
    }
    fn stage_append(&mut self, bytes: &[u8]) -> Result<(), StorageError> {
        self.staged.extend_from_slice(bytes);
        Ok(())
    }
    fn stage_commit(&mut self, id: Record) -> Result<(), StorageError> {
        let bytes = std::mem::take(&mut self.staged);
        self.replace(id, &bytes)
    }
    fn stage_abort(&mut self) {
        self.aborts += 1;
        self.staged.clear();
    }

    fn load(&mut self, id: Record, out: &mut [u8]) -> Result<usize, StorageError> {
        self.reads += 1;
        if self.fail_read {
            return Err(StorageError::Unavailable);
        }
        let bytes = self.records.get(&id.id()).ok_or(StorageError::Missing)?;
        if bytes.len() > out.len() {
            return Err(StorageError::Unavailable);
        }
        out[..bytes.len()].copy_from_slice(bytes);
        Ok(bytes.len())
    }
    fn read_at(&mut self, id: Record, offset: u32, out: &mut [u8]) -> Result<(), StorageError> {
        self.reads += 1;
        if self.fail_read {
            return Err(StorageError::Unavailable);
        }
        let bytes = self.records.get(&id.id()).ok_or(StorageError::Missing)?;
        out.copy_from_slice(
            bytes
                .get(offset as usize..offset as usize + out.len())
                .ok_or(StorageError::Unavailable)?,
        );
        Ok(())
    }
    fn replace(&mut self, id: Record, input: &[u8]) -> Result<(), StorageError> {
        self.write(id, 0, input, true)
    }
    fn replace_at(&mut self, id: Record, offset: u32, input: &[u8]) -> Result<(), StorageError> {
        self.write(id, offset as usize, input, false)
    }
}
struct Services;
impl Crypto for Services {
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
impl Device for Services {
    fn serial(&mut self, out: &mut [u8; 4]) {
        out.fill(0);
    }
    fn now(&mut self) -> u32 {
        0
    }
    fn touched(&mut self) -> bool {
        false
    }
    fn progress(&mut self) -> bool {
        false // Cancel any pending request before the unsupported crypto backend.
    }
    fn led(&mut self, _: bool) {}
}
impl Memory for Services {
    fn wipe(&self, bytes: &mut [u8]) {
        bytes.fill(0);
    }
}
struct Card {
    app: OpenPgp,
    workspace: SessionWorkspace,
    disk: Disk,
}
impl Card {
    fn with<T>(
        &mut self,
        f: impl FnOnce(
            &mut OpenPgp,
            &mut Workspace,
            &mut Platform<
                '_,
                canokey_platform_api::BackendTypes<Disk, Services, Services, Services>,
            >,
        ) -> T,
    ) -> T {
        let mut crypto = Services;
        let mut device = Services;
        let mut platform = Platform::<canokey_platform_api::BackendTypes<_, _, _, _>> {
            storage: &mut self.disk,
            crypto: &mut crypto,
            device: &mut device,
            memory: &Services,
        };
        f(
            &mut self.app,
            &mut self.workspace.classic_with(platform.memory),
            &mut platform,
        )
    }
    fn new() -> Self {
        let mut card = Self {
            app: OpenPgp::new(),
            workspace: SessionWorkspace::new(),
            disk: Disk::default(),
        };
        card.with(|a, _, p| a.install(p)).unwrap();
        card
    }
    fn command(&mut self, ins: u8, parameters: u16, input: &[u8]) -> Result<(u32, Sw), Sw> {
        self.with(|a, w, p| {
            let [p1, p2] = parameters.to_be_bytes();
            let h = Header {
                cla: 0,
                ins,
                p1,
                p2,
            };
            let result = a
                .begin(h, w, p)
                .and_then(|()| a.consume(input, w, p))
                .and_then(|()| a.finish(h, 256, w, p));
            if result.is_err() {
                a.abort(w, p);
            }
            result
        })
    }
    fn verify(&mut self) {
        assert_eq!(self.command(0x20, 0x83, b"12345678"), Ok((0, Sw::SUCCESS)));
    }
    fn aid(&mut self, expected: Result<(u32, Sw), Sw>) {
        assert_eq!(self.command(0xca, 0x4f, &[]), expected);
    }
}

#[test]
fn failed_certificate_binding_aborts_before_the_next_command() {
    use super::wire::{ins, tag};
    let mut card = Card::new();
    card.verify();
    let aborts = card.disk.aborts;
    card.disk.fail_bind = true;
    assert_eq!(
        card.command(ins::PUT_DATA, tag::CERTIFICATE, b"cert"),
        Err(Sw::NOT_ENOUGH_MEMORY)
    );
    assert_eq!(card.disk.aborts, aborts + 1);
    card.disk.fail_bind = false;
    assert_eq!(
        card.command(ins::PUT_DATA, tag::CERTIFICATE, b"cert"),
        Ok((0, Sw::SUCCESS))
    );
}

#[test]
fn button_objects_follow_hardware_in_direct_and_wrapped_access() {
    use super::wire::{ins, tag};
    fn field<'a>(mut data: &'a [u8], wanted: &[u8]) -> Option<&'a [u8]> {
        while !data.is_empty() {
            let (tag, header, len) = canokey_protocol::tlv::read_header(data).unwrap().unwrap();
            let (value, rest) = data[header..].split_at(len.into());
            if tag == wanted {
                return Some(value);
            }
            data = rest;
        }
        None
    }

    let mut c = Card::new();
    c.verify();
    let (n, _) = c.command(ins::GET_DATA, tag::APPLICATION, &[]).unwrap();
    let reply = c.with(|_, w, _| w.output[..n as usize].to_vec());
    let app = field(&reply, &[0x6e]).unwrap();
    let discretionary = field(app, &[0x73]).unwrap();
    let touch = cfg!(feature = "touch");
    assert_eq!(
        field(app, &[0x7f, 0x74]),
        touch.then_some(&[0x81, 0x01, 0x20][..])
    );
    for t in 0xd6..=0xd8 {
        assert_eq!(
            field(discretionary, &[t]),
            touch.then_some(&[0x00, 0x20][..])
        );
    }
    for t in [
        tag::GENERAL_FEATURES,
        tag::UIF_SIG,
        tag::UIF_DEC,
        tag::UIF_AUT,
        tag::TOUCH_CACHE,
    ] {
        let read = c.command(ins::GET_DATA, t, &[]);
        if touch {
            read.unwrap();
        } else {
            assert_eq!(read, Err(Sw::REFERENCE_NOT_FOUND));
            let value: &[u8] = if t == tag::TOUCH_CACHE {
                &[30]
            } else {
                &[0x01, 0x20]
            };
            assert_eq!(
                c.command(ins::PUT_DATA, t, value),
                Err(Sw::REFERENCE_NOT_FOUND)
            );
        }
    }
}

#[test]
fn reset_retry_counter_distinguishes_unset_and_blocked_code() {
    use super::{
        pin,
        wire::{ins, reference, tag},
    };
    let mut c = Card::new();
    let pw1 = c.disk.records[&Record::PgpPw1.id()].clone();
    let reset = ins::RESET_RETRY_COUNTER;
    let pw1_ref = u16::from(reference::PW1_SIGNATURE);
    let unauthorized = Err(Sw::SECURITY_STATUS_NOT_SATISFIED);
    let blocked = Err(Sw::AUTHENTICATION_BLOCKED);

    assert_eq!(c.command(reset, pw1_ref, b"654321"), unauthorized);
    c.verify();
    assert_eq!(
        c.command(ins::PUT_DATA, tag::RESET_CODE, b"abcdefgh"),
        Ok((0, Sw::SUCCESS))
    );
    for remaining in (0..pin::DEFAULT_RETRIES).rev() {
        assert_eq!(
            c.command(reset, pw1_ref, b"wrong RC654321"),
            Err(Sw::retries(remaining))
        );
    }
    assert_eq!(c.command(reset, pw1_ref, b"abcdefgh654321"), blocked);
    assert_eq!(
        c.command(ins::PUT_DATA, tag::RESET_CODE, &[]),
        Ok((0, Sw::SUCCESS))
    );
    assert_eq!(c.command(reset, pw1_ref, b"654321"), unauthorized);
    assert_eq!(c.disk.records[&Record::PgpPw1.id()], pw1);
}

#[test]
fn install_rejects_malformed_state_without_reprovisioning() {
    use super::repository as repo;
    let mut c = Card::new();
    let valid = c.disk.records[&Record::PgpState.id()].clone();
    let mut cases = std::vec![valid[..valid.len() - 1].to_vec()];
    let mut trailing = valid.clone();
    trailing.push(0);
    cases.push(trailing);
    for (offset, value) in [
        (repo::state_layout::VERSION, 0xff),
        (repo::state_layout::TERMINATED, 2),
        (repo::state_layout::PW1_REUSE, 2),
        (repo::state_layout::NAME, 40),
        (repo::state_layout::LOGIN, 64),
        (repo::state_layout::LANGUAGE, 9),
        (repo::state_layout::SEX, 2),
    ] {
        let mut malformed = valid.clone();
        malformed[offset] = value;
        cases.push(malformed);
    }
    for bytes in cases {
        c.disk.records.insert(Record::PgpState.id(), bytes);
        c.app = OpenPgp::new();
        let records = c.disk.records.clone();
        let writes = c.disk.writes;
        assert_eq!(c.with(|a, _, p| a.install(p)), Err(Sw::UNABLE_TO_PROCESS));
        assert_eq!(c.disk.writes, writes, "rejection must not trigger reset");
        assert_eq!(c.disk.records, records, "credentials must remain untouched");
    }
}

#[cfg(feature = "touch")]
#[test]
fn cancelled_uif_consumes_signature_grant_without_using_the_key() {
    use super::repository::{self as repo, key_meta};
    let mut c = Card::new();
    c.with(|_, _, p| repo::save_key(p, 0, key_meta::ORIGIN_GENERATED, &[0x55; key_layout::SIZE]))
        .unwrap();
    c.verify();
    c.command(0xda, 0xd6, &[0x01, 0x20]).unwrap();
    c.command(0x20, 0x81, b"123456").unwrap();
    let before = c.disk.records[&Record::PgpSig.id()].clone();
    assert_eq!(
        c.command(0x2a, 0x9e9a, &[1; 32]),
        Err(Sw::new(0x6600).unwrap())
    );
    assert_eq!(c.disk.records[&Record::PgpSig.id()], before);
    assert_eq!(
        c.command(0x2a, 0x9e9a, &[1; 32]),
        Err(Sw::SECURITY_STATUS_NOT_SATISFIED)
    );
}

#[test]
fn invalid_key_metadata_stops_before_private_key_loading() {
    use super::repository::{self as repo, key_meta};
    let mut c = Card::new();
    c.with(|_, _, p| repo::save_key(p, 0, key_meta::ORIGIN_GENERATED, &[0x55; key_layout::SIZE]))
        .unwrap();
    let valid = c.disk.records[&Record::PgpSig.id()].clone();
    let footer = valid.len() - repo::META_LEN;
    // The button policy is invalid on a card without a touch pad.
    let invalid_policy = if cfg!(feature = "touch") { 0x03 } else { 0x01 };
    for (offset, value) in [
        (0, 0xff),
        (footer + key_meta::VERSION, 0xff),
        (footer + key_meta::TOUCH_POLICY, invalid_policy),
    ] {
        let mut record = valid.clone();
        record[offset] = value;
        c.disk.records.insert(Record::PgpSig.id(), record);
        let mut key = [0xa5; key_layout::SIZE];
        assert_eq!(
            c.with(|_, _, p| repo::load_key(p, 0, &mut key)),
            Err(super::domain::Error::Storage)
        );
        assert_eq!(key, [0xa5; key_layout::SIZE]);
    }
}

#[test]
fn lifecycle_cache_reloads_uncertain_commits_and_revokes_grants() {
    let active = Ok((16, Sw::SUCCESS));
    let terminated = Err(Sw::SELECTED_FILE_TERMINATED);
    let mut c = Card::new();
    c.aid(active);
    let reads = c.disk.reads;
    c.aid(active);
    assert_eq!(c.disk.reads, reads, "repeat selection reuses the cache");
    c.verify();
    assert_eq!(c.command(0xe6, 0, &[]), Ok((0, Sw::SUCCESS)));
    let reads = c.disk.reads;
    c.aid(terminated);
    assert_eq!(
        c.disk.reads, reads,
        "terminated rejection requires no storage read"
    );
    assert_eq!(c.command(0x44, 0, &[]), Ok((0, Sw::SUCCESS)));
    let reads = c.disk.reads;
    c.aid(active);
    assert_eq!(
        c.disk.reads, reads,
        "successful activation primes the cache"
    );

    for applied in [false, true] {
        c.verify();
        c.disk.fail_write = Some(Record::PgpState);
        c.disk.applied = applied;
        assert_eq!(c.command(0xe6, 0, &[]), Err(Sw::UNABLE_TO_PROCESS));
        c.disk.fail_read = true;
        c.aid(Err(Sw::UNABLE_TO_PROCESS));
        c.disk.fail_read = false;
        let reads = c.disk.reads;
        c.aid(if applied { terminated } else { active });
        assert!(
            c.disk.reads > reads,
            "failed reload cannot validate the cache"
        );
        let reads = c.disk.reads;
        c.aid(if applied { terminated } else { active });
        assert_eq!(c.disk.reads, reads);
        if !applied {
            assert_eq!(
                c.command(0xe6, 0, &[]),
                Err(Sw::SECURITY_STATUS_NOT_SATISFIED)
            );
        }
        assert_eq!(
            c.command(0x44, 0, &[]),
            if applied {
                Ok((0, Sw::SUCCESS))
            } else {
                Err(Sw::CONDITIONS_NOT_SATISFIED)
            }
        );
    }

    // An interrupted reinstall remains terminated until a successful retry.
    c.verify();
    c.command(0xe6, 0, &[]).unwrap();
    c.disk.fail_write = Some(Record::PgpPw1);
    c.disk.applied = false;
    assert_eq!(c.command(0x44, 0, &[]), Err(Sw::UNABLE_TO_PROCESS));
    c.aid(terminated);
    assert_eq!(c.command(0x44, 0, &[]), Ok((0, Sw::SUCCESS)));
    c.aid(active);

    // Metadata shares the lifecycle record; uncertain replacements must also
    // invalidate the cached flag, even though the intended flag stays active.
    for applied in [false, true] {
        c.verify();
        c.disk.fail_write = Some(Record::PgpState);
        c.disk.applied = applied;
        assert_eq!(c.command(0xda, 0x5b, b"Alice"), Err(Sw::UNABLE_TO_PROCESS));
        let reads = c.disk.reads;
        c.aid(active);
        assert!(c.disk.reads > reads);
    }

    // A transport reset invalidates even a previously successful cache entry.
    c.with(|a, w, p| a.reset(w, p));
    c.disk.fail_read = true;
    c.aid(Err(Sw::UNABLE_TO_PROCESS));
    c.disk.fail_read = false;
    c.aid(active);
}
