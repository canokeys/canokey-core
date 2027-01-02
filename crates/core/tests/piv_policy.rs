// SPDX-License-Identifier: Apache-2.0
//! Verify that GENERATE and IMPORT reset PIN/touch policies to slot defaults
//! before applying AA/AB overrides instead of inheriting a previous key's policy.
#![cfg(feature = "piv")]

use canokey_core::{Core, platform_api::*};
use std::collections::BTreeMap;

const WIRE_P256: u8 = 0x11;
const PIN_NEVER: u8 = 1;
const PIN_ONCE: u8 = 2;
const PIN_ALWAYS: u8 = 3;
const TOUCH_NEVER: u8 = 1;
const TOUCH_ALWAYS: u8 = 2;
const TOUCH_CACHED: u8 = 3;

fn tlv(tag: u8, value: u8) -> Vec<u8> {
    vec![tag, 0x01, value]
}

#[derive(Default)]
struct Store {
    records: BTreeMap<u8, Vec<u8>>,
    staging: Vec<u8>,
}
impl Storage for Store {
    fn size(&mut self, record: Record) -> Result<u32, StorageError> {
        self.records
            .get(&record.id())
            .map(|v| v.len() as u32)
            .ok_or(StorageError::Missing)
    }
    fn load(&mut self, record: Record, out: &mut [u8]) -> Result<usize, StorageError> {
        let src = self
            .records
            .get(&record.id())
            .ok_or(StorageError::Missing)?;
        if src.len() != out.len() {
            return Err(StorageError::Unavailable);
        }
        out.copy_from_slice(src);
        Ok(src.len())
    }
    fn read_at(&mut self, record: Record, offset: u32, out: &mut [u8]) -> Result<(), StorageError> {
        let src = self
            .records
            .get(&record.id())
            .ok_or(StorageError::Missing)?;
        let at = offset as usize;
        out.copy_from_slice(
            src.get(at..at + out.len())
                .ok_or(StorageError::Unavailable)?,
        );
        Ok(())
    }
    fn replace(&mut self, record: Record, input: &[u8]) -> Result<(), StorageError> {
        self.records.insert(record.id(), input.to_vec());
        Ok(())
    }
    fn remove(&mut self, record: Record) -> Result<(), StorageError> {
        self.records.remove(&record.id());
        Ok(())
    }
    fn stage_parts(&mut self, _record: Record, parts: &[&[u8]]) -> Result<(), StorageError> {
        self.staging.clear();
        for part in parts {
            self.staging.extend_from_slice(part);
        }
        Ok(())
    }
    fn stage_begin(&mut self) -> Result<(), StorageError> {
        self.staging.clear();
        Ok(())
    }
    fn stage_append(&mut self, bytes: &[u8]) -> Result<(), StorageError> {
        self.staging.extend_from_slice(bytes);
        Ok(())
    }
    fn stage_commit(&mut self, record: Record) -> Result<(), StorageError> {
        self.records
            .insert(record.id(), core::mem::take(&mut self.staging));
        Ok(())
    }
    fn stage_abort(&mut self) {
        self.staging.clear();
    }
}

fn block_xor(key: &[u8; 24], input: &[u8; 16]) -> [u8; 16] {
    let mut out = *input;
    for (i, byte) in out.iter_mut().enumerate() {
        *byte ^= key[i] ^ key[i + 8];
    }
    out
}

struct CryptoBackend;
impl Crypto for CryptoBackend {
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
        key: &[u8; 24],
        input: &[u8; 16],
        out: &mut [u8; 16],
    ) -> Result<(), CryptoError> {
        *out = block_xor(key, input);
        Ok(())
    }
    fn mac(&mut self, _: u8, _: &[u8], _: &[u8], _: &mut [u8; 64]) -> Result<(), CryptoError> {
        Err(CryptoError::Failure)
    }
    fn stream(
        &mut self,
        op: StreamOperation,
        _algorithm: u8,
        _scratch: &mut CryptoScratch,
        _input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        match op {
            StreamOperation::PublicInit => Ok(canokey_platform_api::mldsa::DSA65.public_bytes),
            StreamOperation::Read => {
                output.fill(0x44);
                Ok(output.len())
            }
            _ => Err(CryptoError::Failure),
        }
    }
    fn random(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        for (i, b) in out.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(13);
        }
        Ok(())
    }
    fn key_operation(
        &mut self,
        op: KeyOperation,
        _algorithm: u8,
        key: &mut KeyMaterial,
        _input: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        match op {
            KeyOperation::Generate | KeyOperation::GeneratePublic => {
                key.bytes[..32].fill(0x2a);
                out[0] = 0x04;
                out[1..65].fill(0x2a);
                Ok(65)
            }
            KeyOperation::Public => {
                out[0] = 0x04;
                out[1..65].fill(0x2a);
                Ok(65)
            }
            KeyOperation::Validate => Ok(0),
            KeyOperation::EcSign => {
                // Raw r||s followed by der_signature encoding: supply valid r,s < 32 bytes high bit clear.
                out[..64].fill(1);
                Ok(64)
            }
            _ => Err(CryptoError::Failure),
        }
    }
}

struct Dev {
    now_ms: u32,
}
impl Device for Dev {
    fn serial(&mut self, out: &mut [u8; 4]) {
        *out = [1, 2, 3, 4];
    }
    fn now(&mut self) -> u32 {
        self.now_ms
    }
    fn uptime_ms(&mut self) -> u32 {
        self.now_ms
    }
    fn touched(&mut self) -> bool {
        false
    }
    fn progress(&mut self) -> bool {
        self.now_ms += 100;
        true
    }
    fn led(&mut self, _: bool) {}
}

struct Mem;
impl Memory for Mem {
    fn wipe(&self, bytes: &mut [u8]) {
        bytes.fill(0);
    }
}

type B = canokey_platform_api::BackendTypes<Store, CryptoBackend, Dev, Mem>;

struct Env {
    core: Core,
    store: Store,
    crypto: CryptoBackend,
    dev: Dev,
}

impl Env {
    fn new() -> Self {
        let mut e = Self {
            core: Core::new(),
            store: Store::default(),
            crypto: CryptoBackend,
            dev: Dev { now_ms: 10_000 },
        };
        e.with(|core, p| core.install(p).unwrap());
        e.select_piv();
        e
    }

    fn with<T>(&mut self, f: impl FnOnce(&mut Core, &mut Platform<'_, B>) -> T) -> T {
        let mut p = Platform::<B>::new(&mut self.store, &mut self.crypto, &mut self.dev, &Mem);
        f(&mut self.core, &mut p)
    }

    fn send(&mut self, frame: &[u8]) -> Vec<u8> {
        self.with(|core, p| {
            let mut reply = core.receive(0x01, frame, p);
            let mut out = Vec::new();
            let mut buf = [0u8; 258];
            loop {
                let n = core.transmit(reply, &mut buf, p).unwrap();
                out.extend_from_slice(&buf[..n]);
                if n >= 2 && buf[n - 2] == 0x61 {
                    reply = core.receive(0x01, &[0x00, 0xc0, 0x00, 0x00, 0x00], p);
                } else {
                    break;
                }
            }
            out
        })
    }

    fn apdu(&mut self, ins: u8, p1: u8, p2: u8, data: &[u8]) -> Vec<u8> {
        let mut frame = vec![0x00, ins, p1, p2];
        if data.is_empty() {
            frame.push(0);
        } else {
            frame.push(data.len() as u8);
            frame.extend_from_slice(data);
        }
        self.send(&frame)
    }

    fn apdu_ok(&mut self, ins: u8, p1: u8, p2: u8, data: &[u8]) -> Vec<u8> {
        let r = self.apdu(ins, p1, p2, data);
        assert!(
            r.ends_with(&[0x90, 0x00]),
            "INS {:02x} failed: {:02x?}",
            ins,
            r
        );
        r[..r.len() - 2].to_vec()
    }

    fn select_piv(&mut self) {
        let mut aid = vec![0x00, 0xa4, 0x04, 0x00, 11];
        aid.extend_from_slice(&[0xa0, 0x00, 0x00, 0x03, 0x08, 0, 0, 0x10, 0, 1, 0]);
        let r = self.send(&aid);
        assert!(r.ends_with(&[0x90, 0x00]), "SELECT PIV failed: {:02x?}", r);
    }

    fn admin_auth(&mut self) {
        // External authentication: request a challenge with tag 0x81.
        let r = self.apdu_ok(0x87, 0x00, 0x9b, &[0x7c, 0x02, 0x81, 0x00]);
        assert_eq!(r.len(), 20);
        assert_eq!(&r[..4], &[0x7c, 0x12, 0x81, 0x10]);
        let mut challenge = [0u8; 16];
        challenge.copy_from_slice(&r[4..20]);
        let mut proof = self.with(|_, p| {
            let mut out = [0u8; 16];
            p.crypto
                .aes192(
                    &[
                        1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8,
                    ],
                    &challenge,
                    &mut out,
                )
                .unwrap();
            out
        });
        let mut data = vec![0x7c, 0x12, 0x82, 0x10];
        data.extend_from_slice(&proof);
        self.apdu_ok(0x87, 0x00, 0x9b, &data);
        proof.fill(0);
    }

    fn policies(&mut self, slot: u8) -> (u8, u8) {
        let r = self.apdu_ok(0xf7, 0x00, slot, &[]);
        // Prefix: 01 01 <alg> 02 02 <pin> <touch> 03 01 <origin>
        assert_eq!(&r[..2], &[0x01, 0x01], "unexpected metadata: {:02x?}", r);
        assert_eq!(&r[3..5], &[0x02, 0x02], "unexpected policy TLV: {:02x?}", r);
        (r[5], r[6])
    }

    fn generate(&mut self, slot: u8, policies: &[u8]) -> Vec<u8> {
        let mut inner = vec![0x80, 0x01, WIRE_P256];
        inner.extend_from_slice(policies);
        let mut body = vec![0xac, inner.len() as u8];
        body.extend_from_slice(&inner);
        self.apdu(0x47, 0x00, slot, &body)
    }

    fn import_p256(&mut self, slot: u8, policies: &[u8]) -> Vec<u8> {
        let mut body = vec![0x06, 0x20];
        body.extend_from_slice(&[5u8; 32]);
        body.extend_from_slice(policies);
        self.apdu(0xfe, WIRE_P256, slot, &body)
    }

    fn generate_ml_dsa_65(&mut self, slot: u8, policies: &[u8]) -> Vec<u8> {
        // ML-DSA-65 default wire APDU ID is 0xE3.
        let mut inner = vec![0x80, 0x01, 0xe3];
        inner.extend_from_slice(policies);
        let mut body = vec![0xac, inner.len() as u8];
        body.extend_from_slice(&inner);
        self.apdu(0x47, 0x00, slot, &body)
    }

    fn ga_sign(&mut self, slot: u8) -> Vec<u8> {
        let mut ga = vec![0x7c, 0x24, 0x81, 0x20];
        ga.extend_from_slice(&[0x42u8; 32]);
        ga.extend_from_slice(&[0x82, 0x00]);
        self.apdu(0x87, WIRE_P256, slot, &ga)
    }
}

#[test]
fn generate_resets_omitted_and_default_policies_to_slot_defaults() {
    for (slot, default_pin) in [
        (0x9a, PIN_ONCE),
        (0x9c, PIN_ALWAYS),
        (0x9d, PIN_ONCE),
        (0x9e, PIN_NEVER),
        (0x82, PIN_ONCE),
    ] {
        for seed in [
            [tlv(0xaa, PIN_ALWAYS), tlv(0xab, TOUCH_ALWAYS)].concat(),
            [tlv(0xaa, PIN_NEVER), tlv(0xab, TOUCH_CACHED)].concat(),
        ] {
            let mut e = Env::new();
            e.admin_auth();
            let gr = e.generate(slot, &seed);
            assert!(gr.ends_with(&[0x90, 0x00]), "generate failed: {:02x?}", gr);

            let gr2 = e.generate(slot, &[]);
            assert!(gr2.ends_with(&[0x90, 0x00]), "gen2 failed: {:02x?}", gr2);
            assert_eq!(e.policies(slot), (default_pin, TOUCH_NEVER));

            assert!(e.generate(slot, &seed).ends_with(&[0x90, 0x00]));
            let defaults = [tlv(0xaa, 0), tlv(0xab, 0)].concat();
            assert!(e.generate(slot, &defaults).ends_with(&[0x90, 0x00]));
            assert_eq!(e.policies(slot), (default_pin, TOUCH_NEVER));

            assert!(e.generate(slot, &seed).ends_with(&[0x90, 0x00]));
            assert!(
                e.generate(slot, &tlv(0xaa, PIN_NEVER))
                    .ends_with(&[0x90, 0x00])
            );
            assert_eq!(e.policies(slot), (PIN_NEVER, TOUCH_NEVER));

            assert!(e.generate(slot, &seed).ends_with(&[0x90, 0x00]));
            assert!(
                e.generate(slot, &tlv(0xab, TOUCH_CACHED))
                    .ends_with(&[0x90, 0x00])
            );
            assert_eq!(e.policies(slot), (default_pin, TOUCH_CACHED));
        }
    }
}

#[test]
fn import_resets_omitted_and_optional_policies_to_slot_defaults() {
    for (slot, default_pin) in [
        (0x9a, PIN_ONCE),
        (0x9c, PIN_ALWAYS),
        (0x9d, PIN_ONCE),
        (0x9e, PIN_NEVER),
    ] {
        let seed = [tlv(0xaa, PIN_ALWAYS), tlv(0xab, TOUCH_CACHED)].concat();
        let mut e = Env::new();
        e.admin_auth();

        let ir = e.import_p256(slot, &seed);
        assert!(ir.ends_with(&[0x90, 0x00]), "import failed: {:02x?}", ir);
        assert_eq!(e.policies(slot), (PIN_ALWAYS, TOUCH_CACHED));

        assert!(e.import_p256(slot, &[]).ends_with(&[0x90, 0x00]));
        assert_eq!(e.policies(slot), (default_pin, TOUCH_NEVER));

        assert!(e.import_p256(slot, &seed).ends_with(&[0x90, 0x00]));
        let defaults = [tlv(0xaa, 0), tlv(0xab, 0)].concat();
        assert!(e.import_p256(slot, &defaults).ends_with(&[0x90, 0x00]));
        assert_eq!(e.policies(slot), (default_pin, TOUCH_NEVER));

        assert!(e.import_p256(slot, &seed).ends_with(&[0x90, 0x00]));
        assert!(
            e.import_p256(slot, &tlv(0xaa, PIN_NEVER))
                .ends_with(&[0x90, 0x00])
        );
        assert_eq!(e.policies(slot), (PIN_NEVER, TOUCH_NEVER));

        assert!(e.import_p256(slot, &seed).ends_with(&[0x90, 0x00]));
        assert!(
            e.import_p256(slot, &tlv(0xab, TOUCH_ALWAYS))
                .ends_with(&[0x90, 0x00])
        );
        assert_eq!(e.policies(slot), (default_pin, TOUCH_ALWAYS));
    }
}

#[test]
fn resetting_to_defaults_restores_slot_default_authorization_on_ga() {
    let mut e = Env::new();
    e.admin_auth();
    let slot = 0x9e;
    assert!(
        e.generate(slot, &tlv(0xaa, PIN_ALWAYS))
            .ends_with(&[0x90, 0x00])
    );
    let refused = e.ga_sign(slot);
    assert!(
        refused.ends_with(&[0x69, 0x82]),
        "expected 6982: {:02x?}",
        refused
    );

    assert!(e.generate(slot, &[]).ends_with(&[0x90, 0x00]));
    assert_eq!(e.policies(slot), (PIN_NEVER, TOUCH_NEVER));
    assert!(e.ga_sign(slot).ends_with(&[0x90, 0x00]));

    // Slot 9C defaults to PIN_ALWAYS and never touch; restoring defaults after
    // PIN_NEVER must again require PIN for signing.
    let s9c = 0x9c;
    assert!(
        e.generate(s9c, &tlv(0xaa, PIN_NEVER))
            .ends_with(&[0x90, 0x00])
    );
    assert!(e.ga_sign(s9c).ends_with(&[0x90, 0x00]));
    assert!(e.generate(s9c, &[]).ends_with(&[0x90, 0x00]));
    assert_eq!(e.policies(s9c), (PIN_ALWAYS, TOUCH_NEVER));
    assert!(e.ga_sign(s9c).ends_with(&[0x69, 0x82]));

    // Slot 9A defaults to PIN_ONCE: without PIN verification it also rejects.
    assert!(
        e.generate(0x9a, &tlv(0xaa, PIN_NEVER))
            .ends_with(&[0x90, 0x00])
    );
    assert!(e.import_p256(0x9a, &[]).ends_with(&[0x90, 0x00]));
    assert_eq!(e.policies(0x9a), (PIN_ONCE, TOUCH_NEVER));
    assert!(e.ga_sign(0x9a).ends_with(&[0x69, 0x82]));
}

#[test]
fn rejected_replacement_preserves_previous_key_and_policies() {
    let mut e = Env::new();
    e.admin_auth();
    assert!(
        e.generate(
            0x9c,
            &[tlv(0xaa, PIN_NEVER), tlv(0xab, TOUCH_NEVER)].concat()
        )
        .ends_with(&[0x90, 0x00])
    );
    assert_eq!(e.policies(0x9c), (PIN_NEVER, TOUCH_NEVER));
    assert!(e.ga_sign(0x9c).ends_with(&[0x90, 0x00]));

    // Truncated AA policy must fail before touching persistent key/policy state.
    assert!(e.generate(0x9c, &[0xaa]).ends_with(&[0x67, 0x00]));
    assert_eq!(e.policies(0x9c), (PIN_NEVER, TOUCH_NEVER));
    assert!(e.ga_sign(0x9c).ends_with(&[0x90, 0x00]));

    // Invalid policy value (0xff) must also leave the previous key untouched.
    assert!(e.generate(0x9c, &tlv(0xaa, 0xff)).ends_with(&[0x6a, 0x80]));
    assert_eq!(e.policies(0x9c), (PIN_NEVER, TOUCH_NEVER));
    assert!(e.ga_sign(0x9c).ends_with(&[0x90, 0x00]));
    assert!(
        e.import_p256(0x9c, &tlv(0xaa, 0xff))
            .ends_with(&[0x6a, 0x80])
    );
    assert_eq!(e.policies(0x9c), (PIN_NEVER, TOUCH_NEVER));
}

#[test]
fn staged_pq_generate_resets_policies_on_commit() {
    let seed = [tlv(0xaa, PIN_NEVER), tlv(0xab, TOUCH_ALWAYS)].concat();
    let mut e = Env::new();
    e.admin_auth();

    assert!(e.generate_ml_dsa_65(0x9a, &seed).ends_with(&[0x90, 0x00]));
    assert_eq!(e.policies(0x9a), (PIN_NEVER, TOUCH_ALWAYS));

    assert!(e.generate_ml_dsa_65(0x9a, &[]).ends_with(&[0x90, 0x00]));
    assert_eq!(e.policies(0x9a), (PIN_ONCE, TOUCH_NEVER));

    assert!(e.generate_ml_dsa_65(0x9c, &seed).ends_with(&[0x90, 0x00]));
    assert_eq!(e.policies(0x9c), (PIN_NEVER, TOUCH_ALWAYS));
    assert!(
        e.generate_ml_dsa_65(0x9c, &[0xaa, 0x01, 0x00])
            .ends_with(&[0x90, 0x00])
    );
    assert_eq!(e.policies(0x9c), (PIN_ALWAYS, TOUCH_NEVER));
}
