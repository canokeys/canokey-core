// SPDX-License-Identifier: Apache-2.0
extern crate std;
use super::*;
use crate::platform_api::*;
use canokey_platform_api::MemoryBackend;
use std::{vec, vec::Vec};

const PRIVATE_BYTES: usize = canokey_ctap::provision::PRIVATE_KEY_BYTES;
const RP_HASH: [u8; 32] = [0x31; 32];
const KEY_BYTE: u8 = 0x37;
const WORKSPACE_BYTE: u8 = 0xa5;
struct Store {
    certificate: Result<usize, StorageError>,
    key: Result<usize, StorageError>,
    events: Vec<&'static str>,
    counter: u32,
    pin_set: bool,
}
impl Store {
    fn new(certificate: Result<usize, StorageError>, key: Result<usize, StorageError>) -> Self {
        Self {
            certificate,
            key,
            events: Vec::new(),
            counter: 0,
            pin_set: false,
        }
    }
}
impl Storage for Store {
    fn size(&mut self, record: Record) -> Result<u32, StorageError> {
        assert_eq!(record, Record::CtapCertificate);
        self.events.push("certificate");
        self.certificate.map(|length| length as u32)
    }
    fn load(&mut self, record: Record, output: &mut [u8]) -> Result<usize, StorageError> {
        match record {
            Record::CtapAttestationKey => {
                self.events.push("key");
                output.fill(KEY_BYTE);
                self.key
            }
            Record::CtapPin if self.pin_set => {
                output[pin::RETRIES] = pin_protocol::MAX_RETRIES;
                output[pin::PIN_LENGTH] = pin_protocol::MIN_CODE_POINTS;
                output[pin::MIN_PIN_LENGTH] = pin_protocol::MIN_CODE_POINTS;
                Ok(pin::RP_HASHES)
            }
            Record::CtapCounter if self.counter != 0 => {
                output.copy_from_slice(&self.counter.to_be_bytes());
                Ok(4)
            }
            Record::CtapPin | Record::CtapCounter | Record::CtapSm2 => Err(StorageError::Missing),
            Record::CtapMaster => {
                output.copy_from_slice(&[0x69; 32]);
                Ok(32)
            }
            _ => panic!("unexpected material-selection read: {record:?}"),
        }
    }
    fn replace(&mut self, record: Record, bytes: &[u8]) -> Result<(), StorageError> {
        assert_eq!(record, Record::CtapCounter);
        self.counter += 1;
        assert_eq!(bytes, self.counter.to_be_bytes());
        Ok(())
    }
}
#[derive(Default)]
struct Primitives {
    failed_digest: bool,
}
impl Crypto for Primitives {
    canokey_platform_api::unsupported_crypto!(
        p384_sign,
        aes256_cbc,
        digest,
        stream,
        rewind_public,
        aes192
    );
    fn sha256(&mut self, input: &[u8], out: &mut [u8; 32]) -> Result<(), CryptoError> {
        // Allow the RP hash. Fail only on the authorized assertion transcript.
        if input.len() == auth_data::HEADER_BYTES + canokey_ctap::signing::DIGEST_BYTES {
            assert_eq!(
                input[auth_data::FLAGS_OFFSET],
                auth_data::UP | auth_data::UV
            );
            self.failed_digest = true;
            out[..6].fill(0xf3);
            return Err(CryptoError::Failure);
        }
        *out = RP_HASH;
        Ok(())
    }
    fn mac(
        &mut self,
        algorithm: u8,
        _: &[u8],
        _: &[u8],
        out: &mut [u8; 64],
    ) -> Result<(), CryptoError> {
        assert_eq!(algorithm, 0x02); // Native HMAC-SHA-256 selector.
        out.fill(0x22);
        Ok(())
    }
    fn random(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        out.fill(0x11);
        Ok(())
    }
    fn hmac_sha1(&mut self, _: &[u8; 20], _: &[u8], _: &mut [u8; 20]) {
        unreachable!()
    }
    fn key_operation(
        &mut self,
        operation: KeyOperation,
        algorithm: u8,
        _: &mut KeyMaterial,
        _: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        match operation {
            KeyOperation::Public => {
                assert_eq!(algorithm, alg::P256);
                output[..64].fill(0x44);
                Ok(64)
            }
            KeyOperation::EcSign | KeyOperation::EcSignSha384 => {
                panic!("credential failure must precede signing")
            }
            _ => unreachable!(),
        }
    }
}
struct DeviceFixture;
impl Device for DeviceFixture {
    fn serial(&mut self, _: &mut [u8; 4]) {
        unreachable!()
    }
    fn now(&mut self) -> u32 {
        0
    }
    fn touched(&mut self) -> bool {
        true
    }
    fn contactless(&mut self) -> bool {
        true
    }
    fn take_nfc_up(&mut self) -> bool {
        true
    }
    fn progress(&mut self) -> bool {
        true
    }
    fn led(&mut self, _: bool) {}
}
fn make_parameters() -> Parameters {
    let mut wire = [0x00; 128];
    let mut encoder = Encoder::new(&mut wire[..]);
    // CTAP makeCredential: clientDataHash, RP, user, publicKeyCredParams.
    encoder
        .map(4)
        .u8(0x01)
        .bytes(&[0x42; 32])
        .u8(0x02)
        .map(1)
        .str("id")
        .str("x")
        .u8(0x03)
        .map(1)
        .str("id")
        .bytes(b"u")
        .u8(0x04)
        .array(1)
        .map(2)
        .str("alg")
        .i32(-7)
        .str("type")
        .str("public-key")
        .finish()
        .unwrap();
    let length = 128 - encoder.writer().len();
    let mut parser = super::super::credential_request::Parser::new(true);
    parser.consume(&wire[..length]);
    let super::super::Command::Credential(params) = parser.finish().unwrap() else {
        unreachable!()
    };
    params
}

#[test]
fn actual_credential_failure_never_signs_or_publishes_and_erases_all_caller_workspace() {
    for (certificate, key, events) in [
        (Ok(0), Ok(PRIVATE_BYTES), vec!["certificate"]),
        (
            Err(StorageError::Missing),
            Ok(PRIVATE_BYTES),
            vec!["certificate"],
        ),
        (
            Ok(1),
            Err(StorageError::Missing),
            vec!["certificate", "key"],
        ),
        (Ok(1), Ok(PRIVATE_BYTES - 1), vec!["certificate", "key"]),
        (
            Ok(1),
            Err(StorageError::Unavailable),
            vec!["certificate", "key"],
        ),
        (
            Ok(1),
            Err(StorageError::Uncertain),
            vec!["certificate", "key"],
        ),
        (
            Ok(super::super::provision::CERT_LIMIT + 1),
            Err(StorageError::Missing),
            vec!["certificate"],
        ),
        (
            Err(StorageError::Unavailable),
            Err(StorageError::Missing),
            vec!["certificate"],
        ),
        (
            Err(StorageError::Uncertain),
            Err(StorageError::Missing),
            vec!["certificate"],
        ),
    ] {
        let params = make_parameters();
        let mut store = Store::new(certificate, key);
        let mut crypto = Primitives::default();
        let mut backing = SessionWorkspace::new();
        let workspace = backing.classic();
        workspace.key.bytes.fill(WORKSPACE_BYTE);
        workspace.input.fill(WORKSPACE_BYTE);
        workspace.output.fill(WORKSPACE_BYTE);
        let mut session = Session::new();
        let response = session.execute(
            &mut Ok(super::super::Command::Credential(params)),
            &mut backing,
            &mut Platform::new(&mut store, &mut crypto, &mut DeviceFixture, &MemoryBackend),
        );
        assert!(matches!(
            response,
            super::super::Response::Error(Status::Other)
        ));
        assert_eq!(store.events, events);
        assert_eq!(store.counter, 1);
        assert_cleared(&session, &mut backing);
    }
}

fn assert_cleared(session: &Session, backing: &mut SessionWorkspace) {
    let workspace = backing.classic();
    assert!(session.auth_response.is_none());
    assert!(
        workspace
            .key
            .bytes
            .iter()
            .chain(workspace.input.iter())
            .chain(workspace.output.iter())
            .all(|byte| *byte == 0x00)
    );
}

#[test]
fn get_assertion_sha256_failure_stops_before_sign_and_publication() {
    let mut store = Store::new(Err(StorageError::Missing), Err(StorageError::Missing));
    store.pin_set = true;
    store.counter = 9;
    let mut crypto = Primitives::default();
    let mut device = DeviceFixture;
    let mut p = Platform::new(&mut store, &mut crypto, &mut device, &MemoryBackend);
    let mut backing = SessionWorkspace::new();
    let mut session = Session::new();
    let id = credential::create(
        credential::Scheme::P256,
        0x01, // userVerificationOptional
        session.sm2,
        &RP_HASH,
        backing.classic().key,
        &mut p,
    )
    .unwrap();
    // UP normally preserves largeBlobWrite. An internal error must revoke it too.
    session.pin.start_token(
        pin_protocol::PERMISSION_ASSERT | pin::PERMISSION_LARGE_BLOB_WRITE,
        0,
    );
    session.pin.with_token_secret_mut(|key| key.fill(0x07));
    let mut wire = [0x00; 160];
    let mut encoder = Encoder::new(&mut wire[..]);
    // GetAssertion: rpId, clientDataHash, allowList, pinUvAuthParam, pinUvAuthProtocol.
    encoder
        .map(5)
        .u8(0x01)
        .str("x")
        .u8(0x02)
        .bytes(&[0x42; 32])
        .u8(0x03)
        .array(1)
        .map(2)
        .str("id")
        .bytes(&id)
        .str("type")
        .str("public-key")
        .u8(0x06)
        .bytes(&[0x22; pin_protocol::auth_bytes(pin_protocol::V1)])
        .u8(0x07)
        .u8(pin_protocol::V1)
        .finish()
        .unwrap();
    let remaining = encoder.writer().len();
    let mut parser = super::super::credential_request::Parser::new(false);
    parser.consume(&wire[..wire.len() - remaining]);
    let response = session.execute(&mut parser.finish(), &mut backing, &mut p);
    assert!(crypto.failed_digest);
    assert!(matches!(
        response,
        super::super::Response::Error(Status::Other)
    ));
    assert_eq!(store.counter, 10);
    assert_eq!(session.pin.token().permissions(), 0);
    assert_cleared(&session, &mut backing);
}
