// SPDX-License-Identifier: Apache-2.0
//! Inject a failure at every durable reset mutation, including ADMIN PIN recovery.
extern crate std;
use super::*;
use crate::platform_api::{Crypto, CryptoError, Device, Memory, Record, Storage, StorageError};
use std::vec::Vec;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mutation {
    Replace(Record),
    Patch(Record),
    Remove(Record),
    Resize(Record),
    Config,
}
#[derive(Default)]
struct Store {
    mutations: Vec<Mutation>,
    fail_at: Option<usize>,
    identity: Vec<u8>,
    page: Option<[u8; 512]>,
}
impl Store {
    fn mutate(&mut self, operation: Mutation) -> Result<(), StorageError> {
        self.mutations.push(operation);
        if self.fail_at == Some(self.mutations.len() - 1) {
            Err(StorageError::Uncertain)
        } else {
            Ok(())
        }
    }
}
impl Storage for Store {
    fn size(&mut self, _: Record) -> Result<u32, StorageError> {
        Err(StorageError::Missing)
    }
    fn load(&mut self, record: Record, out: &mut [u8]) -> Result<usize, StorageError> {
        if record == Record::FactoryReset && !self.identity.is_empty() {
            out.copy_from_slice(&self.identity);
            return Ok(out.len());
        }
        Err(StorageError::Missing)
    }
    fn config_read(&mut self, offset: usize, out: &mut [u8]) -> Result<(), StorageError> {
        out.copy_from_slice(&self.page.unwrap_or([0xff; 512])[offset..offset + out.len()]);
        Ok(())
    }
    fn config_write(&mut self, page: &[u8; 512]) -> Result<(), StorageError> {
        self.mutate(Mutation::Config)?;
        self.page = Some(*page);
        Ok(())
    }
    fn replace(&mut self, record: Record, data: &[u8]) -> Result<(), StorageError> {
        if record == Record::FactoryReset {
            self.identity = data.to_vec();
        }
        self.mutate(Mutation::Replace(record))
    }
    fn replace_at(&mut self, record: Record, _: u32, _: &[u8]) -> Result<(), StorageError> {
        self.mutate(Mutation::Patch(record))
    }
    fn remove(&mut self, record: Record) -> Result<(), StorageError> {
        self.mutate(Mutation::Remove(record))
    }
    fn resize(&mut self, record: Record, _: u32) -> Result<(), StorageError> {
        self.mutate(Mutation::Resize(record))
    }
}
struct Random;
impl Crypto for Random {
    canokey_platform_api::unsupported_crypto!(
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
        panic!("reset must not calculate credential MACs")
    }
    fn hmac_sha1(&mut self, _: &[u8; 20], _: &[u8], _: &mut [u8; 20]) {
        panic!("reset must not calculate PASS HMACs")
    }
    fn random(&mut self, output: &mut [u8]) -> Result<(), CryptoError> {
        output.fill(0x5a);
        Ok(())
    }
}
struct NoTouch;
impl Device for NoTouch {
    fn serial(&mut self, _: &mut [u8; 4]) {
        panic!("reset must not query identity")
    }
    fn now(&mut self) -> u32 {
        0
    }
    fn touched(&mut self) -> bool {
        panic!("reset flow must not request presence")
    }
    fn progress(&mut self) -> bool {
        panic!("reset flow must not yield")
    }
    fn led(&mut self, _: bool) {}
}
struct Wipe;
impl Memory for Wipe {
    fn wipe(&self, bytes: &mut [u8]) {
        bytes.fill(0);
    }
}

fn execute(fail_at: Option<usize>) -> (bool, Vec<Mutation>) {
    let mut storage = Store::default();
    let mut pass = Pass::new();
    storage.fail_at = fail_at;
    if config::begin_reset(&mut storage).is_err() {
        return (false, storage.mutations);
    }
    let result = run(
        config::pending_reset(&mut storage).unwrap().unwrap(),
        Some(&mut pass),
        &mut crate::applets::ctap::Applet::new(),
        &mut SessionWorkspace::new(),
        &mut Platform::<canokey_platform_api::BackendTypes<_, _, _, _>> {
            storage: &mut storage,
            crypto: &mut Random,
            device: &mut NoTouch,
            memory: &Wipe,
        },
    );
    (result.is_ok(), storage.mutations)
}

#[test]
fn every_failed_mutation_stops_reset_before_later_records_or_pin_recovery() {
    let (success, complete) = execute(None);
    assert!(success);
    assert_eq!(
        complete.first(),
        Some(&Mutation::Replace(Record::FactoryReset))
    );
    assert_eq!(
        &complete[complete.len() - 3..],
        &[
            Mutation::Config,
            Mutation::Replace(Record::AdminPin),
            Mutation::Remove(Record::FactoryReset),
        ]
    );
    for record in [
        Record::CtapAttestationKey,
        Record::CtapCertificate,
        Record::PivKey24,
        Record::PivObject24,
    ] {
        assert!(!complete.contains(&Mutation::Remove(record)));
        assert!(!complete.contains(&Mutation::Replace(record)));
    }
    for index in 0..complete.len() {
        let (success, mutations) = execute(Some(index));
        assert!(!success, "failure at mutation {index} was ignored");
        assert_eq!(
            mutations,
            complete[..=index],
            "reset continued after mutation {index}"
        );
        if index + 2 < complete.len() {
            assert!(!mutations.contains(&Mutation::Replace(Record::AdminPin)));
        }
    }
}
