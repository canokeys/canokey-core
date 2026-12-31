// SPDX-License-Identifier: Apache-2.0
//! Exercise record and crypto failures at the command cleanup boundary.
use super::*;
use crate::platform_api::*;
use crate::runtime::workspace::agreement_layout as agreement;
use core::cell::Cell;

struct Store {
    bytes: [u8; 1369],
    size: Option<usize>,
    fail_at: Option<u32>,
    material_reads: usize,
    fail_material_read: Option<usize>,
}
impl Store {
    fn key(algorithm: u8) -> Self {
        let mut bytes = [0x5a; 1369];
        bytes[0] = 2;
        let footer = 1 + repo::material(algorithm);
        bytes[footer..footer + repo::FIXED_META].copy_from_slice(&[3, algorithm, 2, 2, 0, 0]);
        Self {
            bytes,
            size: Some(1 + repo::material(algorithm) + repo::FIXED_META),
            fail_at: None,
            material_reads: 0,
            fail_material_read: None,
        }
    }
}
impl Storage for Store {
    fn load(&mut self, record: Record, out: &mut [u8]) -> Result<usize, StorageError> {
        assert_eq!(record, Record::PivManagement);
        out.copy_from_slice(&repo::management_record(
            policy::TOUCH_NEVER,
            &repo::DEFAULT_MGMT,
        ));
        Ok(repo::MANAGEMENT_SIZE)
    }
    fn replace(&mut self, _: Record, _: &[u8]) -> Result<(), StorageError> {
        panic!("a failed public-key read must not write storage")
    }
    fn size(&mut self, record: Record) -> Result<u32, StorageError> {
        assert_eq!(record, Record::PivKey0);
        self.size.map(|n| n as u32).ok_or(StorageError::Missing)
    }
    fn read_at(&mut self, record: Record, offset: u32, out: &mut [u8]) -> Result<(), StorageError> {
        assert_eq!(record, Record::PivKey0);
        if !out.is_empty()
            && offset >= 1
            && (offset as usize) < self.size.unwrap_or(0).saturating_sub(repo::FIXED_META)
        {
            self.material_reads += 1;
            if self.fail_material_read == Some(self.material_reads) {
                return Err(StorageError::Unavailable);
            }
        }
        if self.fail_at == Some(offset) && !out.is_empty() {
            // A backend may copy a prefix before reporting an I/O failure.
            out[0] = 0x5a;
            return Err(StorageError::Unavailable);
        }
        let end = offset as usize + out.len();
        if end > self.size.ok_or(StorageError::Missing)? {
            return Err(StorageError::Unavailable);
        }
        out.copy_from_slice(&self.bytes[offset as usize..end]);
        Ok(())
    }
}
struct Backend;
impl Crypto for Backend {
    canokey_platform_api::unsupported_crypto!(
        hmac_sha1,
        p384_sign,
        sha256,
        aes256_cbc,
        digest,
        rewind_public
    );
    fn aes192(
        &mut self,
        _: &[u8; 24],
        _: &[u8; 16],
        out: &mut [u8; 16],
    ) -> Result<(), CryptoError> {
        out[..8].fill(0xac);
        Err(CryptoError::Failure)
    }
    fn key_operation(
        &mut self,
        _: KeyOperation,
        _: u8,
        _: &mut KeyMaterial,
        _: &[u8],
        _: &mut [u8],
    ) -> Result<usize, CryptoError> {
        panic!("invalid/absent key must not reach crypto")
    }
    fn stream(
        &mut self,
        _: StreamOperation,
        _: u8,
        _: &mut CryptoScratch,
        _: &[u8],
        _: &mut [u8],
    ) -> Result<usize, CryptoError> {
        panic!("invalid seed must not reach streaming crypto")
    }
    fn mac(&mut self, _: u8, _: &[u8], _: &[u8], _: &mut [u8; 64]) -> Result<(), CryptoError> {
        unreachable!()
    }
    fn random(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        out.fill(0x5a);
        Ok(())
    }
}
impl Device for Backend {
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
impl Memory for Backend {
    fn wipe(&self, bytes: &mut [u8]) {
        bytes.fill(0);
    }
}
fn rejected(store: &mut Store, status: Sw) {
    let mut p = Platform::<canokey_platform_api::BackendTypes<_, _, _, _>> {
        storage: store,
        crypto: &mut Backend,
        device: &mut Backend,
        memory: &Backend,
    };
    let mut piv = Piv::new();
    let mut workspace = SessionWorkspace::new();
    let h = Header {
        cla: 0,
        ins: 0xf7,
        p1: 0,
        p2: 0x9a,
    };
    piv.begin(h, &mut workspace, &mut p).unwrap();
    // Paint after begin: finish must clear even partially overwritten material.
    let w = workspace.classic_with(p.memory);
    w.key.bytes.fill(0xa5);
    w.output.fill(0xa5);
    assert_eq!(piv.finish(h, 256, &mut workspace, &mut p), Err(status));
    let w = workspace.classic_with(p.memory);
    assert!(w.key.bytes.iter().all(|&b| b == 0));
    assert!(w.input.iter().all(|&b| b == 0));
    assert!(w.output.iter().all(|&b| b == 0));
    assert_eq!(piv.body_len, 0);
}

#[test]
fn invalid_discriminator_or_touch_policy_prevents_material_reads() {
    let footer = 1 + repo::material(alg::RSA4096);
    for offset in [0, footer + repo::TOUCH_POLICY - repo::META_VERSION] {
        let mut store = Store::key(alg::RSA4096);
        store.bytes[offset] = 0xff;
        rejected(&mut store, Sw::UNABLE_TO_PROCESS);
        assert_eq!(store.material_reads, 0);
    }
}

#[test]
fn truncated_seed_and_invalid_key_types_never_reach_crypto() {
    let mut store = Store::key(alg::MLKEM768);
    store.size = Some(6 + 63);
    rejected(&mut store, Sw::UNABLE_TO_PROCESS);
    assert_eq!(store.material_reads, 0);
    for algorithm in [12, 14, 0xff] {
        let mut store = Store::key(alg::P256);
        store.bytes[1 + repo::material(alg::P256) + repo::ALGORITHM - repo::META_VERSION] =
            algorithm;
        rejected(&mut store, Sw::UNABLE_TO_PROCESS);
        assert_eq!(store.material_reads, 0);
    }
}

#[test]
fn missing_and_invalid_key_records_never_load_material() {
    for (size, status) in [
        (None, Sw::REFERENCE_NOT_FOUND),
        (Some(0), Sw::UNABLE_TO_PROCESS),
        (Some(1 + 32 + repo::FIXED_META), Sw::UNABLE_TO_PROCESS),
    ] {
        let mut store = Store::key(alg::P256);
        store.bytes[1 + 32 + repo::ORIGIN - repo::META_VERSION] = 0;
        store.size = size;
        rejected(&mut store, status);
        assert_eq!(store.material_reads, 0);
    }
}

#[test]
fn partial_scalar_and_each_rsa_component_read_failure_clear_the_workspace() {
    for (algorithm, width) in [(alg::P521, 66), (alg::RSA2048, 128), (alg::RSA4096, 256)] {
        let reads = if repo::rsa(algorithm) { 6 } else { 1 };
        for read in 0..reads {
            let mut store = Store::key(algorithm);
            store.fail_at = Some(if read == 0 { 1 } else { 5 + (read - 1) * width });
            rejected(&mut store, Sw::UNABLE_TO_PROCESS);
            assert_eq!(store.material_reads, read as usize + 1);
        }
    }
}

const EPHEMERAL: [u8; agreement::SCALAR_BYTES] = [0x3c; agreement::SCALAR_BYTES];

#[derive(Default)]
struct Streaming {
    ephemeral_public: Option<Result<u8, CryptoError>>,
    initialized: usize,
    finalized: usize,
    final_result: Option<Result<usize, CryptoError>>,
    aborted: usize,
}
impl Crypto for Streaming {
    canokey_platform_api::unsupported_crypto!(
        hmac_sha1,
        p384_sign,
        sha256,
        aes256_cbc,
        digest,
        rewind_public,
        aes192
    );
    fn key_operation(
        &mut self,
        op: KeyOperation,
        algorithm: u8,
        key: &mut KeyMaterial,
        input: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        assert_eq!(algorithm, alg::SM2);
        match op {
            KeyOperation::Generate => {
                key.bytes[..EPHEMERAL.len()].copy_from_slice(&EPHEMERAL);
                Ok(0)
            }
            KeyOperation::Public => {
                let point = if key.bytes.starts_with(&EPHEMERAL) {
                    self.ephemeral_public.take().unwrap_or(Ok(0x5a))?
                } else {
                    0x5a
                };
                out[..agreement::PUBLIC_BYTES].fill(point);
                Ok(agreement::PUBLIC_BYTES)
            }
            KeyOperation::Sm2Exchange => {
                assert!(input.starts_with(&EPHEMERAL));
                Err(CryptoError::Failure)
            }
            _ => panic!("unexpected SM2 operation"),
        }
    }

    fn stream(
        &mut self,
        op: StreamOperation,
        _: u8,
        scratch: &mut CryptoScratch,
        _: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        match op {
            StreamOperation::DecapsulateInit => {
                self.initialized += 1;
                scratch.bytes_mut().fill(0x57);
            }
            StreamOperation::DecapsulateUpdate => (),
            StreamOperation::Abort => self.aborted += 1,
            StreamOperation::DecapsulateFinal => {
                self.finalized += 1;
                out.fill(0x3c);
                return self.final_result.unwrap_or(Ok(mlkem::SHARED_KEY_BYTES));
            }
            _ => panic!("unexpected crypto operation"),
        }
        Ok(0)
    }
    fn mac(&mut self, _: u8, _: &[u8], _: &[u8], _: &mut [u8; 64]) -> Result<(), CryptoError> {
        unreachable!()
    }
    fn random(&mut self, _: &mut [u8]) -> Result<(), CryptoError> {
        unreachable!()
    }
}
struct Gesture {
    samples: usize,
    cancelled: bool,
}
impl Device for Gesture {
    fn serial(&mut self, _: &mut [u8; 4]) {
        unreachable!()
    }
    fn now(&mut self) -> u32 {
        self.samples as u32 * 1000
    }
    fn touched(&mut self) -> bool {
        self.samples += 1;
        self.samples == 2
    }
    fn progress(&mut self) -> bool {
        !self.cancelled
    }
    fn led(&mut self, _: bool) {}
}

fn kem_command() -> [u8; 1098] {
    let mut command = [0; 1098];
    command[..10].copy_from_slice(&[0x7c, 0x82, 0x04, 0x46, 0x82, 0, 0x86, 0x82, 0x04, 0x40]);
    command
}

#[test]
fn decapsulation_clears_stream_and_local_output_on_every_exit() {
    #[derive(Default)]
    struct Wipes {
        stream: Cell<bool>,
        secret: Cell<bool>,
    }
    impl Memory for Wipes {
        fn wipe(&self, bytes: &mut [u8]) {
            if bytes.len() == STREAM_DATA_BYTES && bytes.iter().all(|&b| b == 0x57) {
                self.stream.set(true);
            }
            if bytes == [0x3c; mlkem::SHARED_KEY_BYTES] {
                self.secret.set(true);
            }
            bytes.fill(0);
        }
    }
    let h = Header {
        cla: 0,
        ins: INS_GENERAL_AUTHENTICATE,
        p1: 0xe6,
        p2: 0x9a,
    };
    let mut store = Store::key(alg::MLKEM768);
    store.bytes[65 + repo::TOUCH_POLICY - repo::META_VERSION] = policy::TOUCH_NEVER;
    for final_result in [
        None,
        Some(Err(CryptoError::Failure)),
        Some(Ok(31)),
        Some(Ok(32)),
    ] {
        let mut piv = Piv::new();
        piv.pins.grant = PinGrant::Fresh;
        let mut workspace = SessionWorkspace::new();
        let mut crypto = Streaming {
            final_result,
            ..Default::default()
        };
        let wipes = Wipes::default();
        let mut p = Platform::<canokey_platform_api::BackendTypes<_, _, _, _>> {
            storage: &mut store,
            crypto: &mut crypto,
            device: &mut Backend,
            memory: &wipes,
        };
        piv.begin(h, &mut workspace, &mut p).unwrap();
        piv.consume(&kem_command(), &mut workspace, &mut p).unwrap();
        if let Some(result) = final_result {
            let response = piv.finish(h, 256, &mut workspace, &mut p);
            if matches!(result, Ok(mlkem::SHARED_KEY_BYTES)) {
                assert_eq!(response, Ok((36, Sw::SUCCESS)));
            } else {
                assert_eq!(response, Err(Sw::UNABLE_TO_PROCESS));
            }
            assert!(wipes.secret.get());
        } else {
            piv.cancel(&mut workspace, &mut p);
            assert_eq!(crypto.finalized, 0);
        }
        assert_eq!(crypto.aborted, 1);
        assert!(wipes.stream.get());
        assert!(matches!(piv.request, Request::None));
    }
}

#[test]
fn stream_validation_and_pin_precede_touch_and_one_use_grant() {
    let mut store = Store::key(alg::MLKEM768);
    store.bytes[65 + repo::PIN_POLICY - repo::META_VERSION] = policy::PIN_ALWAYS;
    store.bytes[65 + repo::TOUCH_POLICY - repo::META_VERSION] = policy::TOUCH_ALWAYS;
    let mut crypto = Streaming::default();
    let mut device = Gesture {
        samples: 0,
        cancelled: false,
    };
    let mut piv = Piv::new();
    let mut workspace = SessionWorkspace::new();
    let h = Header {
        cla: 0,
        ins: 0x87,
        p1: 0xe6,
        p2: 0x9a,
    };
    macro_rules! platform {
        () => {
            Platform::<canokey_platform_api::BackendTypes<_, _, _, _>> {
                storage: &mut store,
                crypto: &mut crypto,
                device: &mut device,
                memory: &Backend,
            }
        };
    }
    assert_eq!(
        piv.begin(h, &mut workspace, &mut platform!()),
        Err(Sw::SECURITY_STATUS_NOT_SATISFIED)
    );
    assert_eq!((device.samples, crypto.initialized), (0, 0));
    piv.pins.grant = PinGrant::Fresh;
    // A complete template missing its ciphertext must not take the gesture.
    piv.begin(h, &mut workspace, &mut platform!()).unwrap();
    piv.consume(&[0x7c, 2, 0x82, 0], &mut workspace, &mut platform!())
        .unwrap();
    assert_eq!(
        piv.finish(h, 256, &mut workspace, &mut platform!()),
        Err(Sw::WRONG_DATA)
    );
    piv.close(&mut workspace, &mut platform!());
    assert_eq!(device.samples, 0);

    let command = kem_command();
    piv.begin(h, &mut workspace, &mut platform!()).unwrap();
    piv.consume(
        &command[..command.len() - 1],
        &mut workspace,
        &mut platform!(),
    )
    .unwrap();
    assert_eq!(
        piv.finish(h, 256, &mut workspace, &mut platform!()),
        Err(Sw::WRONG_LENGTH)
    );
    piv.close(&mut workspace, &mut platform!());
    assert_eq!((device.samples, crypto.finalized), (0, 0));

    for cancelled in [true, false] {
        device.cancelled = cancelled;
        device.samples = 0;
        piv.begin(h, &mut workspace, &mut platform!()).unwrap();
        for chunk in command.chunks(193) {
            piv.consume(chunk, &mut workspace, &mut platform!())
                .unwrap();
        }
        assert_eq!(device.samples, 0);
        let result = piv.finish(h, 256, &mut workspace, &mut platform!());
        if cancelled {
            assert_eq!(result, Err(Sw::EXECUTION_ERROR));
            assert_eq!(crypto.finalized, 0);
        } else {
            assert_eq!(result, Ok((36, Sw::SUCCESS)));
            assert_eq!((device.samples, crypto.finalized), (3, 1));
        }
        piv.close(&mut workspace, &mut platform!());
    }
    let initialized = crypto.initialized;
    assert_eq!(
        piv.begin(h, &mut workspace, &mut platform!()),
        Err(Sw::SECURITY_STATUS_NOT_SATISFIED)
    );
    assert_eq!((device.samples, crypto.initialized), (3, initialized));
}

#[test]
fn classic_unauthorized_signature_does_not_consume_touch() {
    let mut store = Store::key(alg::P256);
    store.bytes[33 + repo::TOUCH_POLICY - repo::META_VERSION] = policy::TOUCH_ALWAYS;
    let mut crypto = Streaming::default();
    let mut device = Gesture {
        samples: 0,
        cancelled: false,
    };
    let mut piv = Piv::new();
    let mut workspace = SessionWorkspace::new();
    let h = Header {
        cla: 0,
        ins: 0x87,
        p1: 0x11,
        p2: 0x9a,
    };
    let mut p = Platform::<canokey_platform_api::BackendTypes<_, _, _, _>> {
        storage: &mut store,
        crypto: &mut crypto,
        device: &mut device,
        memory: &Backend,
    };
    piv.begin(h, &mut workspace, &mut p).unwrap();
    let mut command = [0; 38];
    command[..6].copy_from_slice(&[0x7c, 36, 0x82, 0, 0x81, 32]);
    piv.consume(&command, &mut workspace, &mut p).unwrap();
    assert_eq!(
        piv.finish(h, 256, &mut workspace, &mut p),
        Err(Sw::SECURITY_STATUS_NOT_SATISFIED)
    );
    assert_eq!(device.samples, 0);
}

#[test]
fn failed_external_auth_wipes_partial_aes_output() {
    struct WipeObserver(Cell<bool>);
    impl Memory for WipeObserver {
        fn wipe(&self, bytes: &mut [u8]) {
            if bytes.starts_with(&[0xac; 8]) {
                self.0.set(true);
            }
            bytes.fill(0);
        }
    }
    let memory = WipeObserver(Cell::new(false));
    let mut p = Platform::<canokey_platform_api::BackendTypes<_, _, _, _>> {
        storage: &mut Store::key(alg::P256),
        crypto: &mut Backend,
        device: &mut Backend,
        memory: &memory,
    };
    let mut piv = Piv::new();
    piv.admin = true;
    let mut workspace = SessionWorkspace::new();
    let h = Header {
        cla: 0,
        ins: INS_GENERAL_AUTHENTICATE,
        p1: wire_alg::AES192,
        p2: reference::MANAGEMENT,
    };
    piv.begin(h, &mut workspace, &mut p).unwrap();
    piv.consume(
        &[ga_tag::TEMPLATE, 2, ga_tag::CHALLENGE, 0],
        &mut workspace,
        &mut p,
    )
    .unwrap();
    assert_eq!(
        piv.finish(h, 256, &mut workspace, &mut p),
        Err(Sw::UNABLE_TO_PROCESS)
    );
    assert!(memory.0.get());
    assert!(!piv.admin && piv.auth_mode == AuthMode::None);
    assert_eq!(piv.challenge, [0; 16]);
}

#[test]
fn general_authenticate_rejects_f9_before_key_access() {
    // Store panics on any F9 record access and Backend on any primitive, so
    // rejection must precede both, even with PIN authorization present.
    let mut store = Store::key(alg::P384);
    let mut device = Gesture {
        samples: 0,
        cancelled: false,
    };
    let mut p = Platform::<canokey_platform_api::BackendTypes<_, _, _, _>> {
        storage: &mut store,
        crypto: &mut Backend,
        device: &mut device,
        memory: &Backend,
    };
    let mut h = Header {
        cla: 0,
        ins: INS_GENERAL_AUTHENTICATE,
        p1: wire_alg::P384,
        p2: 0xf9,
    };
    let mut piv = Piv::new();
    let mut workspace = SessionWorkspace::new();
    piv.pins.grant = PinGrant::Fresh;
    let mut command = [0; 6 + 48];
    command[..6].copy_from_slice(&[
        ga_tag::TEMPLATE,
        52,
        ga_tag::RESPONSE,
        0,
        ga_tag::CHALLENGE,
        48,
    ]);
    piv.begin(h, &mut workspace, &mut p).unwrap();
    piv.consume(&command, &mut workspace, &mut p).unwrap();
    assert_eq!(
        piv.finish(h, 256, &mut workspace, &mut p),
        Err(Sw::WRONG_P1P2)
    );
    assert_eq!(piv.body_len, 0);

    // Streaming algorithms are rejected before their input is accepted.
    for (cla, p1) in [
        (0, wire_alg::EDDSA_STREAM),
        (0, repo::algorithm_id(alg::MLDSA65, &repo::DEFAULT_CONFIG)),
        (0x10, repo::algorithm_id(alg::SM2, &repo::DEFAULT_CONFIG)),
    ] {
        (h.cla, h.p1) = (cla, p1);
        assert_eq!(piv.begin(h, &mut workspace, &mut p), Err(Sw::WRONG_P1P2));
    }
    assert!(piv.pins.grant == PinGrant::Fresh);
    assert_eq!(device.samples, 0);
}

fn sm2_slot() -> (Store, Header) {
    let mut sm2 = Store::key(alg::SM2);
    let footer = 1 + repo::material(alg::SM2);
    sm2.bytes[footer + repo::PIN_POLICY - repo::META_VERSION] = policy::PIN_NEVER;
    sm2.bytes[footer + repo::TOUCH_POLICY - repo::META_VERSION] = policy::TOUCH_NEVER;
    let h = Header {
        cla: 0,
        ins: INS_GENERAL_AUTHENTICATE,
        p1: repo::algorithm_id(alg::SM2, &repo::DEFAULT_CONFIG),
        p2: 0x9a,
    };
    (sm2, h)
}

#[test]
fn repeated_sm2_start_rejects_before_key_read_and_gesture() {
    let (mut store, h) = sm2_slot();
    let footer = 1 + repo::material(alg::SM2);
    store.bytes[footer + repo::TOUCH_POLICY - repo::META_VERSION] = policy::TOUCH_ALWAYS;
    let mut piv = Piv::new();
    let mut workspace = SessionWorkspace::new();
    let mut crypto = Streaming::default();
    let mut device = Gesture {
        samples: 0,
        cancelled: false,
    };
    let mut p = Platform::new(&mut store, &mut crypto, &mut device, &Backend);
    let start = [ga_tag::TEMPLATE, 2, ga_tag::RESPONSE, 0];
    p.storage.bytes[footer + repo::PIN_POLICY - repo::META_VERSION] = policy::PIN_ALWAYS;
    piv.pins.grant = PinGrant::Fresh;
    piv.begin(h, &mut workspace, &mut p).unwrap();
    piv.consume(&start, &mut workspace, &mut p).unwrap();
    piv.finish(h, 256, &mut workspace, &mut p).unwrap();
    piv.close(&mut workspace, &mut p);
    assert!(piv.pins.grant == PinGrant::Session);
    piv.pins.grant = PinGrant::Fresh;
    let reads = p.storage.material_reads;
    p.device.samples = 0;
    piv.begin(h, &mut workspace, &mut p).unwrap();
    piv.consume(&start, &mut workspace, &mut p).unwrap();
    assert_eq!(
        piv.finish(h, 256, &mut workspace, &mut p),
        Err(Sw::CONDITIONS_NOT_SATISFIED)
    );
    assert_eq!((p.storage.material_reads, p.device.samples), (reads, 0));
    assert!(piv.pins.grant == PinGrant::Fresh);
    assert!(piv.agreement.is_none());
}

#[test]
fn sm2_errors_wipe_the_packet_and_workspace() {
    #[derive(Default)]
    struct PacketWipe(Cell<bool>);
    impl Memory for PacketWipe {
        fn wipe(&self, bytes: &mut [u8]) {
            if bytes.len() == sm2_packet::SIZE && bytes.starts_with(&EPHEMERAL) {
                self.0.set(true);
            }
            bytes.fill(0);
        }
    }

    // 7C {82 empty, 85 {86 static point, 87 ephemeral point}}.
    let mut request = [0x6b; 142];
    request[..11].copy_from_slice(&[0x7c, 0x81, 139, 0x82, 0, 0x85, 0x81, 134, 0x86, 65, 0x04]);
    request[75..78].copy_from_slice(&[0x87, 65, 0x04]);
    enum Failure {
        Public,
        Mismatch,
        Reload,
        Exchange,
    }
    use Failure::*;
    for (initiator, failure) in [
        (true, Public),
        (false, Public),
        (true, Mismatch),
        (true, Reload),
        (false, Reload),
        (true, Exchange),
        (false, Exchange),
    ] {
        let (mut store, h) = sm2_slot();
        let mut piv = Piv::new();
        let mut workspace = SessionWorkspace::new();
        let mut crypto = Streaming::default();
        let wipe = PacketWipe::default();
        let mut device = Backend;
        let mut p = Platform::new(&mut store, &mut crypto, &mut device, &wipe);
        if initiator {
            piv.begin(h, &mut workspace, &mut p).unwrap();
            piv.consume(&[0x7c, 2, 0x82, 0], &mut workspace, &mut p)
                .unwrap();
            piv.finish(h, 256, &mut workspace, &mut p).unwrap();
            piv.close(&mut workspace, &mut p);
            assert!(piv.agreement.is_some());
        }
        let expected = match failure {
            Public => {
                p.crypto.ephemeral_public = Some(Err(CryptoError::Failure));
                Sw::UNABLE_TO_PROCESS
            }
            Mismatch => {
                p.crypto.ephemeral_public = Some(Ok(0x47));
                Sw::CONDITIONS_NOT_SATISFIED
            }
            Reload => {
                p.storage.fail_material_read = Some(p.storage.material_reads + 2);
                Sw::UNABLE_TO_PROCESS
            }
            Exchange => Sw::WRONG_DATA,
        };
        piv.begin(h, &mut workspace, &mut p).unwrap();
        piv.consume(&request, &mut workspace, &mut p).unwrap();
        assert_eq!(piv.finish(h, 256, &mut workspace, &mut p), Err(expected));
        assert!(wipe.0.get());
        assert!(piv.agreement.is_none());
        let w = workspace.classic_with(p.memory);
        assert!(
            w.agreement
                .iter()
                .chain(w.key.bytes.iter())
                .chain(w.input.iter())
                .chain(w.output.iter())
                .all(|&b| b == 0)
        );
    }
}

#[test]
fn rejected_pq_request_wipes_retained_sm2_ephemeral_key() {
    let (mut sm2, mut h) = sm2_slot();
    let mut pq = Store::key(alg::MLKEM768);
    pq.bytes[65 + repo::PIN_POLICY - repo::META_VERSION] = policy::PIN_ALWAYS;
    let mut crypto = Streaming::default();
    let mut device = Backend;
    let mut piv = Piv::new();
    let mut workspace = SessionWorkspace::new();
    let mut p = Platform::<canokey_platform_api::BackendTypes<_, _, _, _>> {
        storage: &mut sm2,
        crypto: &mut crypto,
        device: &mut device,
        memory: &Backend,
    };
    piv.begin(h, &mut workspace, &mut p).unwrap();
    piv.consume(&[0x7c, 2, 0x82, 0], &mut workspace, &mut p)
        .unwrap();
    piv.finish(h, 256, &mut workspace, &mut p).unwrap();
    assert!(piv.agreement.is_some());
    assert!(
        workspace
            .classic_with(p.memory)
            .agreement
            .iter()
            .any(|&b| b != 0)
    );

    p.storage = &mut pq;
    h.p1 = repo::algorithm_id(alg::MLKEM768, &repo::DEFAULT_CONFIG);
    assert_eq!(
        piv.begin(h, &mut workspace, &mut p),
        Err(Sw::SECURITY_STATUS_NOT_SATISFIED)
    );
    assert!(piv.agreement.is_none());
    assert!(matches!(workspace, SessionWorkspace::Working(_)));
    assert!(
        workspace
            .classic_with(p.memory)
            .agreement
            .iter()
            .all(|&b| b == 0)
    );
    assert_eq!(crypto.initialized, 0);
}

#[test]
fn classic_begin_preserves_only_sm2_continuation_and_reset_erases_it() {
    let mut store = Store::key(alg::SM2);
    let mut p = Platform::<canokey_platform_api::BackendTypes<_, _, _, _>> {
        storage: &mut store,
        crypto: &mut Backend,
        device: &mut Backend,
        memory: &Backend,
    };
    for (ins, p1, retained, status) in [
        (
            INS_GENERAL_AUTHENTICATE,
            repo::algorithm_id(alg::SM2, &repo::DEFAULT_CONFIG),
            true,
            Ok(()),
        ),
        (INS_GENERAL_AUTHENTICATE, wire_alg::P256, false, Ok(())),
        (INS_GET_METADATA, 0, false, Ok(())),
        (
            INS_IMPORT_KEY,
            repo::algorithm_id(alg::SM2, &repo::DEFAULT_CONFIG),
            false,
            Err(Sw::SECURITY_STATUS_NOT_SATISFIED),
        ),
    ] {
        let mut piv = Piv::new();
        let mut workspace = SessionWorkspace::new();
        piv.agreement = Some(0);
        let w = workspace.classic_with(p.memory);
        w.agreement.fill(0x5a);
        w.key.bytes.fill(0x5a);
        w.input.fill(0x5a);
        w.output.fill(0x5a);
        let h = Header {
            cla: 0,
            ins,
            p1,
            p2: 0x9a,
        };
        assert_eq!(piv.begin(h, &mut workspace, &mut p), status);
        let w = workspace.classic_with(p.memory);
        assert_eq!(piv.agreement.is_some(), retained);
        assert!(
            w.agreement
                .iter()
                .all(|&b| b == if retained { 0x5a } else { 0 })
        );
        assert!(
            w.key
                .bytes
                .iter()
                .chain(w.input.iter())
                .chain(w.output.iter())
                .all(|&b| b == 0)
        );
        piv.reset(&mut workspace, &mut p);
        assert!(piv.agreement.is_none());
        assert!(
            workspace
                .classic_with(p.memory)
                .agreement
                .iter()
                .all(|&b| b == 0)
        );
    }
}
