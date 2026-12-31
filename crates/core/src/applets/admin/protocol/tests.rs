// SPDX-License-Identifier: Apache-2.0
//! ADMIN command authorization, certificate publication and boot handoff.
extern crate std;
use super::*;
use crate::{
    platform_api::{Crypto, CryptoError, Device, Memory, Record, Storage, StorageError},
    runtime::workspace::SessionWorkspace,
};
use canokey_platform_api::contracts::BootError;
use std::{vec, vec::Vec};

// Opaque fragments exercise staging rather than certificate parsing.
const FRAGMENT: &[u8] = b"certificate fragment";
const PREVIOUS: &[u8] = b"previous certificate";
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Operation {
    Begin,
    Target,
    Append,
    Commit,
    Abort,
    WriteConfig,
}
struct Stage {
    config: [u8; 512],
    calls: Vec<Operation>,
    fail: Option<Operation>,
    pending: Vec<u8>,
    bound: bool,
    committed: Vec<u8>,
}
impl Stage {
    fn new() -> Self {
        Self {
            config: [0xa5; 512],
            calls: Vec::new(),
            fail: None,
            pending: Vec::new(),
            bound: false,
            committed: PREVIOUS.to_vec(),
        }
    }
    fn call(&mut self, operation: Operation) -> Result<(), StorageError> {
        self.calls.push(operation);
        if self.fail == Some(operation) {
            Err(StorageError::Uncertain)
        } else {
            Ok(())
        }
    }
}
impl Storage for Stage {
    fn load(&mut self, _: Record, _: &mut [u8]) -> Result<usize, StorageError> {
        Err(StorageError::Missing)
    }
    fn replace(&mut self, _: Record, _: &[u8]) -> Result<(), StorageError> {
        panic!("staging must publish through commit")
    }
    fn config_read(&mut self, offset: usize, out: &mut [u8]) -> Result<(), StorageError> {
        out.copy_from_slice(&self.config[offset..offset + out.len()]);
        Ok(())
    }
    fn config_write(&mut self, data: &[u8; 512]) -> Result<(), StorageError> {
        self.call(Operation::WriteConfig)?;
        self.config.copy_from_slice(data);
        Ok(())
    }
    fn stage_begin(&mut self) -> Result<(), StorageError> {
        self.call(Operation::Begin)?;
        self.pending.clear();
        self.bound = false;
        Ok(())
    }
    fn stage_target(&mut self, record: Record, _: Option<u32>) -> Result<(), StorageError> {
        assert_eq!(record, Record::CtapCertificate);
        self.call(Operation::Target)?;
        self.bound = true;
        Ok(())
    }
    fn stage_append(&mut self, bytes: &[u8]) -> Result<(), StorageError> {
        assert!(bytes.is_empty() || self.bound);
        self.call(Operation::Append)?;
        self.pending.extend_from_slice(bytes);
        Ok(())
    }
    fn stage_commit(&mut self, record: Record) -> Result<(), StorageError> {
        assert_eq!(record, Record::CtapCertificate);
        self.call(Operation::Commit)?;
        self.committed = core::mem::take(&mut self.pending);
        Ok(())
    }
    fn stage_abort(&mut self) {
        self.calls.push(Operation::Abort);
        self.pending.clear();
    }
}
struct NoCrypto;
impl Crypto for NoCrypto {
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
    fn random(&mut self, _: &mut [u8]) -> Result<(), CryptoError> {
        panic!("staging must not request randomness")
    }
    fn mac(&mut self, _: u8, _: &[u8], _: &[u8], _: &mut [u8; 64]) -> Result<(), CryptoError> {
        panic!("staging must not calculate MACs")
    }
}
struct NoTouch {
    handoff: Result<(), BootError>,
    download: bool,
}
impl Device for NoTouch {
    fn recovery_word(&mut self) -> Option<u32> {
        Some(0xb639a527)
    }
    fn return_to_bootloader(&mut self) -> Result<(), BootError> {
        self.handoff?;
        self.download = true;
        Ok(())
    }
    fn serial(&mut self, _: &mut [u8; 4]) {
        panic!("staging must not query identity")
    }
    fn now(&mut self) -> u32 {
        0
    }
    fn touched(&mut self) -> bool {
        panic!("staging must not request presence")
    }
    fn progress(&mut self) -> bool {
        panic!("staging must not yield")
    }
    fn led(&mut self, _: bool) {}
}
struct Wipe;
impl Memory for Wipe {
    fn wipe(&self, bytes: &mut [u8]) {
        bytes.fill(0);
    }
}
struct Fixture {
    storage: Stage,
    crypto: NoCrypto,
    device: NoTouch,
}
impl Fixture {
    fn new() -> Self {
        Self {
            storage: Stage::new(),
            crypto: NoCrypto,
            device: NoTouch {
                handoff: Err(BootError::Absent),
                download: false,
            },
        }
    }
    fn platform(&mut self) -> Platform<'_, impl crate::platform_api::Backends> {
        Platform::<canokey_platform_api::BackendTypes<_, _, _, _>> {
            storage: &mut self.storage,
            crypto: &mut self.crypto,
            device: &mut self.device,
            memory: &Wipe,
        }
    }
}
fn header() -> Header {
    Header {
        cla: 0,
        ins: INS_PROVISION_ATTESTATION,
        p1: 0,
        p2: 0,
    }
}

#[test]
fn authorized_complete_certificate_publishes_once_without_abort() {
    let mut fixture = Fixture::new();
    let mut admin = Admin::new();
    let mut grants = Grants { admin: true };
    let mut workspace = SessionWorkspace::new();
    let mut p = fixture.platform();
    admin.begin(header(), &grants, &mut p).unwrap();
    admin
        .consume(FRAGMENT, &mut workspace.classic_with(&Wipe), &mut p)
        .unwrap();
    assert!(matches!(
        admin.finish(
            header(),
            0,
            &mut grants,
            None,
            &mut p,
            &mut workspace.classic_with(&Wipe)
        ),
        Ok(Action::Response(0))
    ));
    admin.abort_transaction(&mut p);
    assert_eq!(fixture.storage.committed, FRAGMENT);
    assert_eq!(
        fixture.storage.calls,
        vec![
            Operation::Begin,
            Operation::Target,
            Operation::Append,
            Operation::Commit
        ]
    );
}

#[test]
fn failed_certificate_binding_releases_stage_before_command_cleanup() {
    let mut fixture = Fixture::new();
    fixture.storage.fail = Some(Operation::Target);
    let mut admin = Admin::new();
    let mut p = fixture.platform();
    assert_eq!(
        admin.begin(header(), &Grants { admin: true }, &mut p),
        Err(Sw::UNABLE_TO_PROCESS)
    );
    admin.abort_transaction(&mut p);
    assert_eq!(
        fixture.storage.calls,
        [Operation::Begin, Operation::Target, Operation::Abort]
    );
    assert_eq!(fixture.storage.committed, PREVIOUS);
}

#[test]
fn cancellation_and_failed_publication_keep_previous_certificate() {
    for commit_failure in [false, true] {
        let mut fixture = Fixture::new();
        let mut admin = Admin::new();
        let mut grants = Grants { admin: true };
        let mut workspace = SessionWorkspace::new();
        let mut p = fixture.platform();
        admin.begin(header(), &grants, &mut p).unwrap();
        admin
            .consume(FRAGMENT, &mut workspace.classic_with(&Wipe), &mut p)
            .unwrap();
        drop(p);
        if commit_failure {
            fixture.storage.fail = Some(Operation::Commit);
        }
        let mut p = fixture.platform();
        if commit_failure {
            assert!(matches!(
                admin.finish(
                    header(),
                    0,
                    &mut grants,
                    None,
                    &mut p,
                    &mut workspace.classic_with(&Wipe)
                ),
                Err(Sw::UNABLE_TO_PROCESS)
            ));
        } else {
            admin.cancel_command(&mut workspace.classic_with(&Wipe), &mut p);
        }
        admin.abort_transaction(&mut p);
        assert_eq!(fixture.storage.committed, PREVIOUS);
        assert!(fixture.storage.pending.is_empty());
        assert_eq!(
            fixture
                .storage
                .calls
                .iter()
                .filter(|&&op| op == Operation::Abort)
                .count(),
            1
        );
        assert_eq!(
            fixture.storage.calls.contains(&Operation::Commit),
            commit_failure
        );
    }
}

#[test]
fn authorization_bounds_and_append_failure_never_publish() {
    for append_failure in [false, true] {
        let mut fixture = Fixture::new();
        let mut admin = Admin::new();
        let mut workspace = SessionWorkspace::new();
        let mut p = fixture.platform();
        assert_eq!(
            admin.begin(header(), &Grants::default(), &mut p),
            Err(Sw::SECURITY_STATUS_NOT_SATISFIED)
        );
        drop(p);
        assert!(fixture.storage.calls.is_empty());
        if append_failure {
            fixture.storage.fail = Some(Operation::Append);
        }
        let mut p = fixture.platform();
        admin
            .begin(header(), &Grants { admin: true }, &mut p)
            .unwrap();
        let oversized = [0; crate::applets::ctap::provision::CERT_LIMIT + 1];
        let bytes = if append_failure { FRAGMENT } else { &oversized };
        assert_eq!(
            admin.consume(bytes, &mut workspace.classic_with(&Wipe), &mut p),
            Err(if append_failure {
                Sw::UNABLE_TO_PROCESS
            } else {
                Sw::WRONG_LENGTH
            })
        );
        admin.abort_transaction(&mut p);
        assert_eq!(fixture.storage.committed, PREVIOUS);
        assert!(!fixture.storage.calls.contains(&Operation::Commit));
        assert_eq!(
            fixture.storage.calls.contains(&Operation::Append),
            append_failure
        );
    }
}

fn command(
    fixture: &mut Fixture,
    ins: u8,
    p1: u8,
    p2: u8,
    authorized: bool,
    data: &[u8],
) -> Result<(), Sw> {
    let mut admin = Admin::new();
    let mut grants = Grants { admin: authorized };
    let mut workspace = SessionWorkspace::new();
    let mut w = workspace.classic_with(&Wipe);
    let mut p = fixture.platform();
    let h = Header {
        cla: 0,
        ins,
        p1,
        p2,
    };
    admin.begin(h, &grants, &mut p)?;
    admin.consume(data, &mut w, &mut p)?;
    admin
        .finish(h, 0, &mut grants, None, &mut p, &mut w)
        .map(|_| ())
}

fn vendor(fixture: &mut Fixture, p2: u8, authorized: bool, data: &[u8]) -> Result<(), Sw> {
    command(fixture, INS_VENDOR, 0xff, p2, authorized, data)
}

const ROM_WORD: [u8; 4] = 0xb639a527u32.to_ne_bytes();

#[test]
fn vendor_boot_commands_require_admin_payload_and_defined_bits() {
    let mut fixture = Fixture::new();
    fixture.device.handoff = Ok(());
    for p2 in [0x00, 0x01, 0x04, 0x05] {
        assert_eq!(
            vendor(&mut fixture, p2, false, RECOVERY_PAYLOAD),
            Err(Sw::SECURITY_STATUS_NOT_SATISFIED)
        );
        assert_eq!(vendor(&mut fixture, p2, true, &[]), Err(Sw::WRONG_P1P2));
    }
    // Bit 1 is reserved. Bits 3–7 are undefined.
    for p2 in [0x02, 0x03, 0x08, 0x80] {
        assert_eq!(
            vendor(&mut fixture, p2, true, RECOVERY_PAYLOAD),
            Err(Sw::WRONG_P1P2)
        );
    }
    assert_eq!(fixture.storage.config, [0xa5; 512]);
    assert!(!fixture.device.download);
}

#[test]
fn permanent_mode_still_allows_rom_handoff_with_or_without_configuration() {
    let mut fixture = Fixture::new();
    fixture.device.handoff = Err(BootError::Locked);
    assert_eq!(vendor(&mut fixture, 0x00, true, RECOVERY_PAYLOAD), Ok(()));
    assert_eq!(&fixture.storage.config[..4], &ROM_WORD);
    assert_eq!(&fixture.storage.config[4..], &[0xa5; 508]);
    assert_eq!(vendor(&mut fixture, 0x01, true, RECOVERY_PAYLOAD), Ok(()));
    assert_eq!(&fixture.storage.config[..4], &ROM_WORD);
    assert_eq!(&fixture.storage.config[4..], &[0xff; 508]);
    assert!(!fixture.device.download);
}

#[test]
fn resident_bootloader_handoff_requires_a_transient_application() {
    for p2 in [0x04, 0x05] {
        let mut fixture = Fixture::new();
        assert_eq!(
            vendor(&mut fixture, p2, true, RECOVERY_PAYLOAD),
            Err(Sw::WRONG_P1P2)
        );
        fixture.device.handoff = Err(BootError::Locked);
        assert_eq!(
            vendor(&mut fixture, p2, true, RECOVERY_PAYLOAD),
            Err(Sw::CONDITIONS_NOT_SATISFIED)
        );
        assert!(fixture.storage.calls.is_empty());
        fixture.device.handoff = Ok(());
        assert_eq!(vendor(&mut fixture, p2, true, RECOVERY_PAYLOAD), Ok(()));
        assert!(fixture.device.download);
        let expected = if p2 == 0x05 { [0xff; 512] } else { [0xa5; 512] };
        assert_eq!(fixture.storage.config, expected);
    }
}

#[test]
fn clear_config_requires_committed_download_mode() {
    let mut fixture = Fixture::new();
    fixture.device.handoff = Err(BootError::Write);
    assert_eq!(
        vendor(&mut fixture, 0x05, true, RECOVERY_PAYLOAD),
        Err(Sw::UNABLE_TO_PROCESS)
    );
    assert!(fixture.storage.calls.is_empty());

    fixture.device.handoff = Ok(());
    fixture.storage.fail = Some(Operation::WriteConfig);
    assert_eq!(
        vendor(&mut fixture, 0x05, true, RECOVERY_PAYLOAD),
        Err(Sw::UNABLE_TO_PROCESS)
    );
    assert!(fixture.device.download);
}

#[cfg(not(feature = "usb"))]
#[test]
fn contactless_product_omits_wired_commands() {
    let mut fixture = Fixture::new();
    // The NFC switch, LED and WebUSB settings do not exist.
    assert_eq!(
        command(&mut fixture, 0x14, 1, 0, true, &[]),
        Err(Sw::INS_NOT_SUPPORTED)
    );
    for p1 in [0x01, 0x05] {
        assert_eq!(
            command(&mut fixture, INS_CONFIG, p1, 1, true, &[]),
            Err(Sw::WRONG_P1P2)
        );
    }
    assert_eq!(fixture.storage.config, [0xa5; 512]);
}
