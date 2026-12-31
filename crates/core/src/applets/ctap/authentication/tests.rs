// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::platform_api::*;
use canokey_platform_api::MemoryBackend;

struct Forbidden;
impl Storage for Forbidden {
    fn load(&mut self, _: Record, _: &mut [u8]) -> Result<usize, StorageError> {
        panic!("rejected request read policy");
    }
    fn replace(&mut self, _: Record, _: &[u8]) -> Result<(), StorageError> {
        panic!("rejected request wrote storage");
    }
}
impl Crypto for Forbidden {
    canokey_platform_api::unsupported_crypto!(hmac_sha1, aes192);
    fn p384_sign(
        &mut self,
        _: &[u8; 48],
        _: &[u8; 48],
        _: &mut [u8; 96],
    ) -> Result<(), CryptoError> {
        panic!("rejected request used p384_sign");
    }
    fn sha256(&mut self, _: &[u8], _: &mut [u8; 32]) -> Result<(), CryptoError> {
        panic!("rejected request hashed RP");
    }
    fn aes256_cbc(
        &mut self,
        _: bool,
        _: &[u8; 32],
        _: &[u8; 16],
        _: &mut [u8],
    ) -> Result<(), CryptoError> {
        panic!("rejected request used AES");
    }
    fn digest(
        &mut self,
        _: DigestOperation,
        _: &mut HashState,
        _: &[u8],
        _: &mut [u8],
    ) -> Result<(), CryptoError> {
        panic!("rejected request used digest");
    }
    fn stream(
        &mut self,
        _: StreamOperation,
        _: u8,
        _: &mut CryptoScratch,
        _: &[u8],
        _: &mut [u8],
    ) -> Result<usize, CryptoError> {
        panic!("rejected request used stream crypto");
    }
    fn rewind_public(&mut self, _: &mut CryptoScratch) -> bool {
        panic!("rejected request rewound public key");
    }
    fn key_operation(
        &mut self,
        _: KeyOperation,
        _: u8,
        _: &mut KeyMaterial,
        _: &[u8],
        _: &mut [u8],
    ) -> Result<usize, CryptoError> {
        panic!("rejected request ran key operation");
    }
    fn mac(&mut self, _: u8, _: &[u8], _: &[u8], _: &mut [u8; 64]) -> Result<(), CryptoError> {
        panic!("rejected request authenticated token");
    }
    fn random(&mut self, _: &mut [u8]) -> Result<(), CryptoError> {
        panic!("rejected request generated key material");
    }
}
impl Device for Forbidden {
    fn serial(&mut self, _: &mut [u8; 4]) {
        panic!("rejected request read device");
    }
    fn now(&mut self) -> u32 {
        panic!("rejected request entered timer");
    }
    fn touched(&mut self) -> bool {
        panic!("rejected request checked presence");
    }
    fn progress(&mut self) -> bool {
        panic!("rejected request entered progress");
    }
    fn led(&mut self, _: bool) {
        panic!("rejected request prompted presence");
    }
}

#[test]
fn silent_secret_rejection_precedes_policy_rp_crypto_and_probe_with_outer_erasure() {
    for auth_length in [None, Some(0), Some(16), Some(32)] {
        let mut bytes = [0x00; 256];
        let mut encoder = Encoder::new(&mut bytes[..]);
        let fields =
            4 + u64::from(auth_length.is_some()) + u64::from(matches!(auth_length, Some(16 | 32)));
        encoder
            .map(fields)
            .u8(0x01)
            .str("x")
            .u8(0x02)
            .bytes(&[0x42; 32])
            .u8(0x04)
            .map(1)
            .str("hmac-secret")
            .map(3)
            .u8(1)
            .map(5)
            .u8(1)
            .u8(2)
            .u8(3)
            .i32(-25)
            .i32(-1)
            .u8(1)
            .i32(-2)
            .bytes(&[0x42; 32])
            .i32(-3)
            .bytes(&[0x24; 32])
            .u8(2)
            .bytes(&[0x11; 32])
            .u8(3)
            .bytes(&[0x22; 16])
            .u8(0x05)
            .map(1)
            .str("up")
            .bool(false);
        if let Some(len) = auth_length {
            let auth = [0x77; 32];
            encoder.u8(0x06).bytes(&auth[..len]);
            if len != 0 {
                encoder.u8(0x07).u8(if len == 16 { 1 } else { 2 });
            }
        }
        encoder.finish().unwrap();
        let length = 256 - encoder.writer().len();
        let mut parser = super::super::credential_request::Parser::new(false);
        parser.consume(&bytes[..length]);
        let Ok(super::super::Command::Credential(params)) = parser.finish() else {
            panic!("valid silent hmac-secret assertion schema");
        };
        assert!(params.hmac.is_some());
        assert!(!params.up);
        assert_eq!(params.auth_len, auth_length);
        let mut session = Session::new();
        session
            .pin
            .with_token_secret_mut(|secret| secret.fill(0x55));
        session.pin.commit_agreement();
        session.assertion.remaining = 2;
        session.assertion.client_hash.fill(0x33);
        let mut backing = SessionWorkspace::new();
        let workspace = backing.classic();
        workspace.input.fill(0xa5);
        workspace.output.fill(0xa5);
        workspace.key.bytes.fill(0xa5);
        assert_eq!(
            session.credential(
                Some(&params),
                &mut backing,
                &mut Platform::new(
                    &mut Forbidden,
                    &mut Forbidden,
                    &mut Forbidden,
                    &MemoryBackend
                ),
            ),
            Err(Status::UnsupportedOption)
        );
        let workspace = backing.classic();
        assert!(
            workspace
                .input
                .iter()
                .chain(workspace.output.iter())
                .chain(workspace.key.bytes.iter())
                .all(|byte| *byte == 0x00)
        );
        assert_eq!(session.assertion.remaining, 0);
        assert_eq!(session.assertion.client_hash, [0x00; 32]);
        assert!(session.pin.agreement_ready());
        assert_eq!(
            session.pin.token().with_secret(|secret| *secret),
            [0x55; 32]
        );
    }
}
