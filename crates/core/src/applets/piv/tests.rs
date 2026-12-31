// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::platform_api::*;

#[derive(Default)]
struct Store {
    bytes: Option<[u8; STATE_LEN]>,
    fail: bool,
    partial_read: bool,
    fail_at: Option<usize>,
    commit_on_error: bool,
    writes: usize,
}
impl Storage for Store {
    fn replace_at(&mut self, id: Record, offset: u32, input: &[u8]) -> Result<(), StorageError> {
        assert_eq!(id, Record::PivState);
        assert_eq!(input.len(), 1);
        assert!([1, 2].contains(&offset));
        let mut bytes = self.bytes.ok_or(StorageError::Missing)?;
        bytes[offset as usize] = input[0];
        self.replace(id, &bytes)
    }
    fn load(&mut self, _: Record, out: &mut [u8]) -> Result<usize, StorageError> {
        let bytes = self.bytes.as_ref().ok_or(StorageError::Missing)?;
        if self.partial_read {
            out[..PUK_VALUE].copy_from_slice(&bytes[..PUK_VALUE]);
            return Err(StorageError::Unavailable);
        }
        out.copy_from_slice(bytes);
        Ok(STATE_LEN)
    }
    fn replace(&mut self, _: Record, input: &[u8]) -> Result<(), StorageError> {
        self.writes += 1;
        let failed = self.fail || self.fail_at == Some(self.writes);
        if !failed || self.commit_on_error {
            self.bytes = Some(input.try_into().unwrap());
        }
        if failed {
            Err(StorageError::Uncertain)
        } else {
            Ok(())
        }
    }
}
struct CryptoBackend;
impl Crypto for CryptoBackend {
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
        unreachable!()
    }
    fn random(&mut self, _: &mut [u8]) -> Result<(), CryptoError> {
        unreachable!()
    }
    fn hmac_sha1(&mut self, _: &[u8; 20], _: &[u8], _: &mut [u8; 20]) {
        unreachable!()
    }
}
struct DeviceBackend;
impl Device for DeviceBackend {
    fn serial(&mut self, _: &mut [u8; 4]) {
        unreachable!()
    }
    fn now(&mut self) -> u32 {
        0
    }
    fn touched(&mut self) -> bool {
        false
    }
    fn progress(&mut self) -> bool {
        true
    }
    fn led(&mut self, _: bool) {}
}
struct MemoryBackend;
impl Memory for MemoryBackend {
    fn wipe(&self, bytes: &mut [u8]) {
        bytes.fill(0);
    }
}

macro_rules! platform {
    ($store:expr) => {
        Platform::<canokey_platform_api::BackendTypes<_, _, _, _>> {
            storage: $store,
            crypto: &mut CryptoBackend,
            device: &mut DeviceBackend,
            memory: &MemoryBackend,
        }
    };
}
fn command(piv: &mut Pins, store: &mut Store, ins: u8, p1: u8, p2: u8, data: &[u8]) -> Sw {
    let h = Header {
        cla: 0,
        ins,
        p1,
        p2,
    };
    let mut p = platform!(store);
    match ins {
        0x20 => piv.verify(h, data, &mut p),
        0x24 | 0x2c => piv.change(h, data, &mut p),
        _ => Err(Sw::INS_NOT_SUPPORTED),
    }
    .map(|_| Sw::SUCCESS)
    .unwrap_or_else(|sw| sw)
}
fn installed() -> (Pins, Store) {
    let mut piv = Pins::new();
    let mut store = Store::default();
    piv.defaults(RETRIES, RETRIES, &mut platform!(&mut store))
        .unwrap();
    (piv, store)
}
#[test]
fn verify_status_retries_and_logout() {
    let (mut piv, mut store) = installed();
    assert_eq!(
        command(&mut piv, &mut store, 0x20, 0, 0x80, &[]),
        Sw::retries(3)
    );
    assert_eq!(
        command(&mut piv, &mut store, 0x20, 0, 0x80, b"00000000"),
        Sw::retries(2)
    );
    assert_eq!(
        command(&mut piv, &mut store, 0x20, 0, 0x80, PIN),
        Sw::SUCCESS
    );
    assert_eq!(piv.pin_tries, 3);
    let writes = store.writes;
    assert_eq!(
        command(&mut piv, &mut store, 0x20, 0, 0x80, &[]),
        Sw::SUCCESS
    );
    assert_eq!(
        command(&mut piv, &mut store, 0x20, 0xff, 0x80, &[]),
        Sw::SUCCESS
    );
    assert_eq!(store.writes, writes);
    assert_eq!(
        command(&mut piv, &mut store, 0x20, 0, 0x80, &[]),
        Sw::retries(3)
    );
}
#[test]
fn failed_verify_revokes_session_and_block_survives_restart() {
    let (mut piv, mut store) = installed();
    assert_eq!(
        command(&mut piv, &mut store, 0x20, 0, 0x80, PIN),
        Sw::SUCCESS
    );
    for remaining in (0..RETRIES).rev() {
        assert_eq!(
            command(&mut piv, &mut store, 0x20, 0, 0x80, b"00000000"),
            Sw::retries(remaining)
        );
        assert!(!piv.verified());
    }
    piv.install(&mut platform!(&mut store)).unwrap();
    assert_eq!(
        command(&mut piv, &mut store, 0x20, 0, 0x80, PIN),
        Sw::AUTHENTICATION_BLOCKED
    );
    assert_eq!(
        command(&mut piv, &mut store, 0x20, 0, 0x80, &[]),
        Sw::retries(0)
    );
}
#[test]
fn change_pin_and_puk_then_unblock_with_new_pin() {
    let (mut piv, mut store) = installed();
    assert_eq!(
        command(
            &mut piv,
            &mut store,
            0x24,
            0,
            0x80,
            b"123456\xff\xff654321\xff\xff"
        ),
        Sw::SUCCESS
    );
    assert!(piv.verified());
    assert_eq!(
        command(
            &mut piv,
            &mut store,
            0x24,
            0,
            0x81,
            b"12345678abcde\x00\x80\xff"
        ),
        Sw::SUCCESS
    );
    for _ in 0..RETRIES {
        command(&mut piv, &mut store, 0x20, 0, 0x80, PIN);
    }
    assert_eq!(piv.pin_tries, 0);
    assert_eq!(
        command(
            &mut piv,
            &mut store,
            0x2c,
            0,
            0x80,
            b"12345678111111\xff\xff"
        ),
        Sw::retries(2)
    );
    assert_eq!(
        command(
            &mut piv,
            &mut store,
            0x2c,
            0,
            0x80,
            b"abcde\x00\x80\xff111111\xff\xff"
        ),
        Sw::SUCCESS
    );
    assert_eq!(piv.puk_tries, 3);
    assert!(!piv.verified());
    piv.install(&mut platform!(&mut store)).unwrap();
    assert_eq!(
        command(&mut piv, &mut store, 0x20, 0, 0x80, b"111111\xff\xff"),
        Sw::SUCCESS
    );
}
#[test]
fn malformed_commands_preserve_authorization_and_retries() {
    let (mut piv, mut store) = installed();
    assert_eq!(
        command(&mut piv, &mut store, 0x20, 0, 0x80, PIN),
        Sw::SUCCESS
    );
    let writes = store.writes;
    for (ins, p1, p2, data, sw) in [
        (0x20, 0xff, 0x80, &PIN[..], Sw::WRONG_LENGTH),
        (0x20, 0, 0x81, &[][..], Sw::REFERENCE_NOT_FOUND),
        (0x24, 1, 0x80, &[][..], Sw::WRONG_P1P2),
        (0x24, 0, 0x82, &[][..], Sw::REFERENCE_NOT_FOUND),
        (0x2c, 0, 0x80, &PUK[..], Sw::WRONG_LENGTH),
        (0x20, 0, 0x80, b"12345\xff\xff\xff", Sw::WRONG_DATA),
        (0x24, 0, 0x80, b"12345A\xff\xff87654321", Sw::WRONG_DATA),
        (0x24, 0, 0x80, b"123456\xff\xff123456\xff7", Sw::WRONG_DATA),
        (0x2c, 0, 0x80, b"12345678123456\x00\x00", Sw::WRONG_DATA),
    ] {
        assert_eq!(command(&mut piv, &mut store, ins, p1, p2, data), sw);
    }
    assert!(piv.grant == PinGrant::Fresh);
    assert_eq!(writes, store.writes);
}
#[test]
fn uncertain_storage_blocks_verification_until_reinstall() {
    for commit_on_error in [false, true] {
        let (mut piv, mut store) = installed();
        command(&mut piv, &mut store, 0x20, 0, 0x80, b"00000000");
        store.fail = true;
        store.commit_on_error = commit_on_error;
        assert_eq!(
            command(&mut piv, &mut store, 0x20, 0, 0x80, PIN),
            Sw::UNABLE_TO_PROCESS
        );
        assert!(!piv.available);
        assert!(!piv.verified());
        store.fail = false;
        assert_eq!(
            command(&mut piv, &mut store, 0x20, 0, 0x80, PIN),
            Sw::UNABLE_TO_PROCESS
        );
        piv.install(&mut platform!(&mut store)).unwrap();
        let durable = store.bytes.unwrap()[PIN_REMAINING];
        assert_eq!(durable, if commit_on_error { 1 } else { 2 });
        assert_eq!(
            command(&mut piv, &mut store, 0x20, 0, 0x80, &[]),
            Sw::retries(durable)
        );
        assert_eq!(
            command(&mut piv, &mut store, 0x20, 0, 0x80, PIN),
            Sw::SUCCESS
        );
    }
}

#[test]
fn wrong_change_consumes_retries_and_blocked_puk_cannot_reset_pin() {
    let (mut piv, mut store) = installed();
    for reference in [0x80, 0x81] {
        for remaining in (0..RETRIES).rev() {
            assert_eq!(
                command(
                    &mut piv,
                    &mut store,
                    0x24,
                    0,
                    reference,
                    b"0000000099999999"
                ),
                Sw::retries(remaining)
            );
        }
    }
    piv.install(&mut platform!(&mut store)).unwrap();
    assert_eq!(
        command(&mut piv, &mut store, 0x2c, 0, 0x80, b"1234567811111111"),
        Sw::AUTHENTICATION_BLOCKED
    );
}

#[test]
fn uncertain_pin_change_requires_reload_of_actual_committed_value() {
    for commit_on_error in [false, true] {
        let (mut piv, mut store) = installed();
        store.fail_at = Some(store.writes + 3);
        store.commit_on_error = commit_on_error;
        assert_eq!(
            command(
                &mut piv,
                &mut store,
                0x24,
                0,
                0x80,
                b"123456\xff\xff99999999"
            ),
            Sw::UNABLE_TO_PROCESS
        );
        assert!(!piv.verified());
        piv.reset();
        assert_eq!(
            command(&mut piv, &mut store, 0x20, 0, 0x80, b"99999999"),
            Sw::UNABLE_TO_PROCESS
        );
        piv.install(&mut platform!(&mut store)).unwrap();
        let expected = if commit_on_error { b"99999999" } else { PIN };
        assert_eq!(
            command(&mut piv, &mut store, 0x20, 0, 0x80, expected),
            Sw::SUCCESS
        );
    }
}

#[test]
fn uncertain_puk_decrement_revokes_pin_grant_and_reloads_durable_retries() {
    for commit_on_error in [false, true] {
        let (mut piv, mut store) = installed();
        assert_eq!(
            command(&mut piv, &mut store, 0x20, 0, 0x80, PIN),
            Sw::SUCCESS
        );
        store.fail = true;
        store.commit_on_error = commit_on_error;
        assert_eq!(
            command(&mut piv, &mut store, 0x2c, 0, 0x80, b"1234567811111111"),
            Sw::UNABLE_TO_PROCESS
        );
        assert!(!piv.available);
        assert!(!piv.verified());
        store.fail = false;
        piv.install(&mut platform!(&mut store)).unwrap();
        let durable = store.bytes.unwrap()[PUK_REMAINING];
        assert_eq!(durable, if commit_on_error { 2 } else { 3 });
        assert_eq!(piv.puk_tries, durable);
    }
}

#[test]
fn credential_operations_wipe_loaded_bytes_even_on_read_or_write_failure() {
    use core::cell::Cell;
    struct RecordWipe(Cell<bool>);
    impl Memory for RecordWipe {
        fn wipe(&self, bytes: &mut [u8]) {
            if bytes.len() == STATE_LEN && bytes[PIN_VALUE..PUK_VALUE] == *b"65432100" {
                self.0.set(true);
            }
            bytes.fill(0);
        }
    }

    let (mut pins, mut store) = installed();
    let memory = RecordWipe(Cell::new(false));
    let mut crypto = CryptoBackend;
    let mut device = DeviceBackend;
    let mut p = Platform::new(&mut store, &mut crypto, &mut device, &memory);
    let change = Header {
        cla: 0,
        ins: 0x24,
        p1: 0,
        p2: 0x80,
    };
    let verify = Header {
        ins: 0x20,
        ..change
    };
    pins.change(change, b"123456\xff\xff65432100", &mut p)
        .unwrap();
    assert!(memory.0.replace(false));
    pins.install(&mut p).unwrap();
    assert!(memory.0.replace(false));
    pins.verify(verify, b"65432100", &mut p).unwrap();
    assert!(memory.0.replace(false));

    // A partial read must revoke a previous grant without charging a retry.
    let writes = p.storage.writes;
    p.storage.partial_read = true;
    assert_eq!(
        pins.verify(verify, b"65432100", &mut p),
        Err(Sw::UNABLE_TO_PROCESS)
    );
    assert!(!pins.verified() && !pins.available);
    assert_eq!(p.storage.writes, writes);
    assert!(memory.0.replace(false));
    p.storage.partial_read = false;
    pins.install(&mut p).unwrap();
    memory.0.set(false);
    p.storage.fail = true;
    assert_eq!(
        pins.verify(verify, b"65432100", &mut p),
        Err(Sw::UNABLE_TO_PROCESS)
    );
    assert!(memory.0.get());
}

#[test]
fn missing_record_cannot_restore_default_credentials() {
    let (mut pins, mut store) = installed();
    store.bytes = None;
    assert_eq!(
        command(&mut pins, &mut store, 0x20, 0, 0x80, PIN),
        Sw::UNABLE_TO_PROCESS
    );
    assert_eq!(
        pins.install(&mut platform!(&mut store)),
        Err(Sw::UNABLE_TO_PROCESS)
    );
    assert!(store.bytes.is_none());
}
