// SPDX-License-Identifier: Apache-2.0
use super::wire::{key_tag, limits, object_tag, policy, slot, wire_alg};
pub use crate::mechanisms::key_algorithm::{EC_MAX_BYTES, edwards, montgomery, rsa, width};
use crate::mechanisms::key_storage;
use crate::platform_api::alg;
use crate::{
    Platform,
    platform_api::{Record, StorageError},
};
use canokey_platform_api::{Memory as _, Storage as _};
use canokey_protocol::response::StatusWord as Sw;
pub const SLOTS: [u8; KEY_COUNT] = [
    slot::AUTHENTICATION,
    slot::SIGNATURE,
    slot::KEY_MANAGEMENT,
    slot::CARD_AUTHENTICATION,
    // NIST SP 800-73 retired key-management slots 0x82..=0x95.
    0x82,
    0x83,
    0x84,
    0x85,
    0x86,
    0x87,
    0x88,
    0x89,
    0x8a,
    0x8b,
    0x8c,
    0x8d,
    0x8e,
    0x8f,
    0x90,
    0x91,
    0x92,
    0x93,
    0x94,
    0x95,
    slot::ATTESTATION,
];
// Both assigned PIV record groups are contiguous in the storage namespace.
const fn records<const N: usize>(first: Record) -> [Record; N] {
    let mut records = [first; N];
    let mut i = 0;
    while i < N {
        records[i] = match Record::from_id(first.id() + i as u8) {
            Some(record) => record,
            None => panic!("PIV record range"),
        };
        i += 1;
    }
    records
}
pub const KEYS: [Record; KEY_COUNT] = records(Record::PivKey0);
pub const OBJECTS: [Record; ADMIN_OBJECT_INDEX + 1] = records(Record::PivObject0);
// Version byte offset and value of the PIN, management and config records.
pub const VERSION: usize = 0;
pub const FORMAT_VERSION: u8 = 1;
// Key records start with the shared key_storage discriminator (0x02).
pub const KEY_FORMAT_VERSION: u8 = 2;
// Key metadata footer version. Version 2 used a fixed 78-byte name field.
pub const META_FORMAT_VERSION: u8 = 3;
pub const NAME_MAX: usize = 78;
pub const USER_KEY_COUNT: usize = 24;
pub const ATTESTATION_KEY: usize = USER_KEY_COUNT;
pub const KEY_COUNT: usize = USER_KEY_COUNT + 1;
pub const HEADER: usize = 1;
// Key disk layout: discriminator, key material, NAME_LENGTH name bytes, then
// six fixed bytes (version, algorithm, origin, PIN policy, touch policy,
// NAME_LENGTH). Unnamed records with key material up to 57 bytes fit in
// CIU LittleFS's 64-byte inline limit.
// The RAM view (META bytes) right-aligns the name before the fixed bytes so
// the persisted footer is one contiguous suffix; unused name bytes are zero.
// NAME_LENGTH counts bytes, not characters. ORIGIN is 0 absent / 1 generated /
// 2 imported; PIN_POLICY and TOUCH_POLICY use wire::policy values.
pub const NAME_END: usize = NAME_MAX;
pub const FIXED_META: usize = 6;
pub const META: usize = NAME_END + FIXED_META;
pub const META_VERSION: usize = NAME_END;
pub const ALGORITHM: usize = META_VERSION + 1;
pub const ORIGIN: usize = META_VERSION + 2;
pub const PIN_POLICY: usize = META_VERSION + 3;
pub const TOUCH_POLICY: usize = META_VERSION + 4;
pub const NAME_LENGTH: usize = META_VERSION + 5;
const _: () = assert!(NAME_LENGTH + 1 == META);
// Algorithm-mapping record: enable byte, then fifteen wire IDs in the order of
// EXTENSION_ALGORITHMS below. These values are APDU IDs, not platform_api::alg IDs.
// The default PQ IDs run E2..E7 as ML-DSA-44/65/87, then ML-KEM-512/768/1024.
pub const CONFIG_BYTES: usize = 1 + EXTENSION_ALGORITHMS.len();
pub const NO_ALGORITHM: u8 = 0xff; // Empty key slot has no selected algorithm.
pub const DEFAULT_CONFIG: [u8; CONFIG_BYTES] = [
    0x01, 0xe0, 0x05, 0x16, 0xe1, 0x53, 0x15, 0x54, 0xe3, 0xe6, 0xe2, 0xe5, 0xe8, 0xe9, 0xe4, 0xe7,
];
// Factory AES-192 management key: bytes 0x01..=0x08 repeated three times.
pub const DEFAULT_MGMT: [u8; MANAGEMENT_KEY_BYTES] = [
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
];
pub fn io(_: StorageError) -> Sw {
    Sw::UNABLE_TO_PROCESS
}
/// Mapping for writes that can grow a record: key commits and PUT DATA.
/// Other storage failures keep the constant mapping in `io`.
pub fn space(error: StorageError) -> Sw {
    key_storage::growth_error(error, Sw::NOT_ENOUGH_MEMORY, Sw::UNABLE_TO_PROCESS)
}
pub fn slot(id: u8) -> Result<usize, Sw> {
    SLOTS.iter().position(|s| *s == id).ok_or(Sw::WRONG_P1P2)
}
/// Resolve a slot whose private key clients may use. F9 signs only the
/// certificates that ATTEST builds: signing client-selected input would let
/// anyone with card access forge attestations, whatever its PIN/touch policy.
pub fn ordinary_slot(id: u8) -> Result<usize, Sw> {
    match slot(id)? {
        ATTESTATION_KEY => Err(Sw::WRONG_P1P2),
        index => Ok(index),
    }
}
pub fn material(a: u8) -> usize {
    key_storage::length(rsa(a), width(a))
}
pub fn pq(a: u8) -> bool {
    crate::platform_api::mldsa::parameters(a).is_some()
        || crate::platform_api::mlkem::parameters(a).is_some()
}
pub fn public_bytes(a: u8) -> Option<usize> {
    crate::platform_api::mldsa::parameters(a)
        .map(|p| p.public_bytes)
        .or_else(|| crate::platform_api::mlkem::parameters(a).map(|p| p.public_bytes))
}
// Configuration bytes 1..15 assign wire IDs in this order.
const EXTENSION_ALGORITHMS: [u8; 15] = [
    alg::ED25519,
    alg::RSA3072,
    alg::RSA4096,
    alg::X25519,
    alg::SECP256K1,
    alg::P521,
    alg::SM2,
    alg::MLDSA65,
    alg::MLKEM768,
    alg::MLDSA44,
    alg::MLKEM512,
    alg::ED448,
    alg::X448,
    alg::MLDSA87,
    alg::MLKEM1024,
];
pub fn algorithm(id: u8, c: &[u8; CONFIG_BYTES]) -> Result<u8, Sw> {
    match id {
        wire_alg::P256 => return Ok(alg::P256),
        wire_alg::P384 => return Ok(alg::P384),
        wire_alg::RSA2048 => return Ok(alg::RSA2048),
        _ => (),
    };
    // Configuration byte 0 enables vendor algorithms. Standard PIV IDs above
    // remain available even when extensions are disabled.
    if c[0] != 0 {
        for (i, a) in EXTENSION_ALGORITHMS.iter().enumerate() {
            if c[i + 1] == id {
                return Ok(*a);
            }
        }
    }
    Err(Sw::WRONG_DATA)
}
pub fn algorithm_id(a: u8, c: &[u8; CONFIG_BYTES]) -> u8 {
    match a {
        alg::P256 => wire_alg::P256,
        alg::P384 => wire_alg::P384,
        alg::RSA2048 => wire_alg::RSA2048,
        _ => EXTENSION_ALGORITHMS
            .iter()
            .position(|v| *v == a)
            .map_or(0, |i| c[i + 1]),
    }
}
// Disabled mappings also reject standard/reserved and duplicate IDs; dispatch
// could silently select a different algorithm from the one requested.
pub fn config_valid(c: &[u8]) -> bool {
    c.len() == CONFIG_BYTES
        && c[0] <= 1
        && c[1..].iter().enumerate().all(|(i, v)| {
            !matches!(
                *v,
                wire_alg::DEFAULT
                    | wire_alg::TDEA
                    | wire_alg::AES192
                    | wire_alg::RSA2048
                    | wire_alg::P256
                    | wire_alg::P384
                    | wire_alg::EDDSA_STREAM
            ) && !c[1..i + 1].contains(v)
        })
}
/// Fill a caller-owned metadata buffer; its contents are valid only on success.
/// Keeping the output separate from the status avoids a second large return
/// buffer on targets whose ABI returns Result<[u8; META], Sw> indirectly.
pub fn read_meta(
    id: usize,
    p: &mut Platform<'_, impl crate::platform_api::Backends>,
    m: &mut [u8; META],
) -> Result<(), Sw> {
    m.fill(0);
    let n = match p.storage.size(KEYS[id]) {
        Err(StorageError::Missing) => 0,
        Ok(n) => n,
        Err(e) => return Err(io(e)),
    };
    if n == 0 {
        m[META_VERSION] = META_FORMAT_VERSION;
        m[ALGORITHM] = NO_ALGORITHM;
        m[PIN_POLICY] = match SLOTS[id] {
            slot::SIGNATURE => policy::PIN_ALWAYS,
            slot::CARD_AUTHENTICATION | slot::ATTESTATION => policy::PIN_NEVER,
            _ => policy::PIN_ONCE,
        };
        m[TOUCH_POLICY] = policy::TOUCH_NEVER;
        return Ok(());
    }
    let fixed: &mut [u8; FIXED_META] = (&mut m[META_VERSION..]).try_into().unwrap();
    let valid =
        key_storage::read_footer(p.storage, KEYS[id], n, KEY_FORMAT_VERSION, fixed, |f, n| {
            let at = |i: usize| f[i - META_VERSION];
            !(at(META_VERSION) != META_FORMAT_VERSION
                || width(at(ALGORITHM)) == 0
                || at(ORIGIN) < 1
                || at(ORIGIN) > 2
                || at(PIN_POLICY) < policy::PIN_NEVER
                || at(PIN_POLICY) > policy::PIN_ALWAYS
                || at(TOUCH_POLICY) > policy::TOUCH_CACHED
                || at(NAME_LENGTH) > NAME_MAX as u8
                || n as usize
                    != HEADER + material(at(ALGORITHM)) + at(NAME_LENGTH) as usize + FIXED_META)
        })
        .map_err(io)?;
    if !valid {
        m.fill(0);
        return Err(Sw::UNABLE_TO_PROCESS);
    }
    let length = m[NAME_LENGTH] as u32;
    if length == 0 {
        return Ok(());
    }
    p.storage
        .read_at(
            KEYS[id],
            n - FIXED_META as u32 - length,
            &mut m[NAME_END - length as usize..NAME_END],
        )
        .map_err(io)
}
/// Stored label bytes of a validated metadata view.
pub fn name(m: &[u8; META]) -> &[u8] {
    &m[NAME_END - m[NAME_LENGTH] as usize..NAME_END]
}
/// Replace the label; the caller validates `value.len() <= NAME_MAX`.
pub fn set_name(m: &mut [u8; META], value: &[u8]) {
    m[..NAME_END].fill(0);
    m[NAME_END - value.len()..NAME_END].copy_from_slice(value);
    m[NAME_LENGTH] = value.len() as u8;
}
/// Persisted metadata suffix: the label followed by the fixed bytes.
pub fn footer(m: &[u8; META]) -> &[u8] {
    &m[NAME_END - m[NAME_LENGTH] as usize..]
}
pub fn load(
    id: usize,
    m: &[u8; META],
    key: &mut [u8; crate::platform_api::key_layout::SIZE],
    p: &mut Platform<'_, impl crate::platform_api::Backends>,
) -> Result<(), Sw> {
    if m[ORIGIN] == 0 {
        return Err(Sw::REFERENCE_NOT_FOUND);
    }
    let a = m[ALGORITHM];
    key_storage::load(p.storage, KEYS[id], HEADER as u32, rsa(a), width(a), key).map_err(io)
}
pub fn save(
    id: usize,
    m: &[u8; META],
    key: &[u8; crate::platform_api::key_layout::SIZE],
    p: &mut Platform<'_, impl crate::platform_api::Backends>,
) -> Result<(), Sw> {
    let a = m[ALGORITHM];
    key_storage::commit(p.storage, KEYS[id], rsa(a), width(a), key, footer(m)).map_err(space)
}
/// A label change resizes the record, so it republishes the existing key with
/// the new footer through staging; interruption keeps the old key and label.
#[inline(never)]
pub fn save_name(
    id: usize,
    m: &[u8; META],
    key: &mut [u8; crate::platform_api::key_layout::SIZE],
    p: &mut Platform<'_, impl crate::platform_api::Backends>,
) -> Result<(), Sw> {
    let result = load(id, m, key, p).and_then(|()| save(id, m, key, p));
    p.memory.wipe(key);
    result
}
pub fn policies(m: &mut [u8; META], mut b: &[u8]) -> Result<(), Sw> {
    while !b.is_empty() {
        let (t, v) = super::codec::take(&mut b)?;
        if v.len() != 1 {
            return Err(Sw::WRONG_LENGTH);
        }
        policy(m, t, v[0])?;
    }
    Ok(())
}
pub fn policy(m: &mut [u8; META], t: u8, v: u8) -> Result<(), Sw> {
    if !matches!(t, key_tag::PIN_POLICY | key_tag::TOUCH_POLICY) || v > policy::TOUCH_CACHED {
        return Err(Sw::WRONG_DATA);
    }
    if v != policy::DEFAULT {
        m[if t == key_tag::PIN_POLICY {
            PIN_POLICY
        } else {
            TOUCH_POLICY
        }] = v;
    }
    Ok(())
}
/// Storage policy for a PIV data object. The tag is a wire identifier; index
/// selects OBJECTS and is not itself a Record ID or a byte offset.
pub struct ObjectDescriptor {
    pub index: usize,
    pub capacity_bytes: usize,
    pub requires_pin: bool,
}
// Existing object quotas, including their stored TLV wrappers. These are flash
// object limits, not sizes of the shared APDU buffer.
const DATA_OBJECT_CAPACITY_BYTES: usize = 3040;
const ADMIN_OBJECT_CAPACITY_BYTES: usize = 128;
pub const CHUID_OBJECT_INDEX: usize = 25;
pub const CAPABILITY_OBJECT_INDEX: usize = 28;
const ADMIN_OBJECT_INDEX: usize = 33;

pub fn object(tag: u32) -> Option<ObjectDescriptor> {
    // Standard object tags form a small dense interval. The high bit records
    // PIN policy; 0xff is an unassigned tag, not an object or record number.
    const PIN: u8 = 0x80;
    const UNUSED: u8 = 0xff;
    const FIRST: u32 = object_tag::CERT_CARD_AUTHENTICATION;
    const COUNT: usize = (object_tag::IRIS_IMAGES - FIRST + 1) as usize;
    const STANDARD: [u8; COUNT] = {
        let mut table = [UNUSED; COUNT];
        let entries = [
            (object_tag::CERT_AUTHENTICATION, 0),
            (object_tag::CERT_SIGNATURE, 1),
            (object_tag::CERT_KEY_MANAGEMENT, 2),
            (object_tag::CERT_CARD_AUTHENTICATION, 3),
            (object_tag::CHUID, CHUID_OBJECT_INDEX as u8),
            (object_tag::FINGERPRINTS, PIN | 26),
            (object_tag::SECURITY, 27),
            (object_tag::CAPABILITY, CAPABILITY_OBJECT_INDEX as u8),
            (object_tag::FACIAL_IMAGE, PIN | 29),
            (object_tag::PRINTED_INFORMATION, PIN | 30),
            (object_tag::KEY_HISTORY, 31),
            (object_tag::IRIS_IMAGES, PIN | 32),
        ];
        let mut i = 0;
        while i < entries.len() {
            table[(entries[i].0 - FIRST) as usize] = entries[i].1;
            i += 1;
        }
        let mut tag = object_tag::CERT_RETIRED_FIRST;
        while tag <= object_tag::CERT_RETIRED_LAST {
            table[(tag - FIRST) as usize] = 4 + (tag - object_tag::CERT_RETIRED_FIRST) as u8;
            tag += 1;
        }
        table
    };
    let entry = match tag {
        object_tag::CERT_ATTESTATION => ATTESTATION_KEY as u8,
        object_tag::ADMIN => ADMIN_OBJECT_INDEX as u8,
        _ => *STANDARD.get(tag.checked_sub(object_tag::CERT_CARD_AUTHENTICATION)? as usize)?,
    };
    if entry == UNUSED {
        return None;
    }
    let index = usize::from(entry & !PIN);
    Some(ObjectDescriptor {
        index,
        capacity_bytes: if index < KEY_COUNT {
            limits::CERTIFICATE_OBJECT_BYTES
        } else if index == ADMIN_OBJECT_INDEX {
            ADMIN_OBJECT_CAPACITY_BYTES
        } else {
            DATA_OBJECT_CAPACITY_BYTES
        },
        requires_pin: entry & PIN != 0,
    })
}
pub const MANAGEMENT_KEY_BYTES: usize = 24;
pub const MANAGEMENT_SIZE: usize = MANAGEMENT_KEY + MANAGEMENT_KEY_BYTES;
pub const MANAGEMENT_TOUCH: usize = 1;
pub const MANAGEMENT_KEY: usize = 2;
pub fn management_record(touch: u8, key: &[u8]) -> [u8; MANAGEMENT_SIZE] {
    let mut record = [0; MANAGEMENT_SIZE];
    record[VERSION] = FORMAT_VERSION;
    record[MANAGEMENT_TOUCH] = touch;
    record[MANAGEMENT_KEY..].copy_from_slice(key);
    record
}
pub fn management(
    p: &mut Platform<'_, impl crate::platform_api::Backends>,
) -> Result<[u8; MANAGEMENT_SIZE], Sw> {
    let mut b = [0; MANAGEMENT_SIZE];
    if p.storage.load(Record::PivManagement, &mut b).map_err(io)? != MANAGEMENT_SIZE
        || b[VERSION] != FORMAT_VERSION
        || !matches!(
            b[MANAGEMENT_TOUCH],
            policy::TOUCH_NEVER | policy::TOUCH_ALWAYS
        )
    {
        p.memory.wipe(&mut b);
        return Err(Sw::UNABLE_TO_PROCESS);
    }
    Ok(b)
}

#[cfg(test)]
mod object_tests {
    use super::*;

    #[test]
    fn dense_object_table_preserves_slots_limits_and_pin_policy() {
        // Include every tag in and around both standard and vendor intervals,
        // plus extremes to catch subtraction/wraparound and high-bit aliasing.
        for tag in (0x5fc000..=0x600000).chain([0, 0x5fbfff, 0x805fc105, u32::MAX]) {
            let describe = |object: Option<ObjectDescriptor>| {
                object.map(|o| (o.index, o.capacity_bytes, o.requires_pin))
            };
            assert_eq!(
                describe(object(tag)),
                describe(reference_object(tag)),
                "{tag:08x}"
            );
        }
    }
    fn reference_object(tag: u32) -> Option<ObjectDescriptor> {
        let cert = match tag {
            object_tag::CERT_AUTHENTICATION => Some(0),
            object_tag::CERT_SIGNATURE => Some(1),
            object_tag::CERT_KEY_MANAGEMENT => Some(2),
            object_tag::CERT_CARD_AUTHENTICATION => Some(3),
            object_tag::CERT_RETIRED_FIRST..=object_tag::CERT_RETIRED_LAST => {
                Some(4 + (tag - object_tag::CERT_RETIRED_FIRST) as usize)
            }
            object_tag::CERT_ATTESTATION => Some(ATTESTATION_KEY),
            _ => None,
        };
        if let Some(i) = cert {
            return Some(ObjectDescriptor {
                index: i,
                capacity_bytes: limits::CERTIFICATE_OBJECT_BYTES,
                requires_pin: false,
            });
        }
        let (i, pin) = match tag {
            object_tag::CHUID => (CHUID_OBJECT_INDEX, false),
            object_tag::FINGERPRINTS => (26, true),
            object_tag::SECURITY => (27, false),
            object_tag::CAPABILITY => (CAPABILITY_OBJECT_INDEX, false),
            object_tag::FACIAL_IMAGE => (29, true),
            object_tag::PRINTED_INFORMATION => (30, true),
            object_tag::KEY_HISTORY => (31, false),
            object_tag::IRIS_IMAGES => (32, true),
            object_tag::ADMIN => (ADMIN_OBJECT_INDEX, false),
            _ => return None,
        };
        Some(ObjectDescriptor {
            index: i,
            capacity_bytes: if i == ADMIN_OBJECT_INDEX {
                ADMIN_OBJECT_CAPACITY_BYTES
            } else {
                DATA_OBJECT_CAPACITY_BYTES
            },
            requires_pin: pin,
        })
    }
}

#[test]
fn budget_rejection_maps_to_not_enough_memory() {
    assert_eq!(space(StorageError::NoSpace).value(), 0x6a84);
    assert_eq!(space(StorageError::Uncertain), Sw::UNABLE_TO_PROCESS);
    assert_eq!(io(StorageError::NoSpace), Sw::UNABLE_TO_PROCESS);
}

#[test]
fn algorithm_shapes_cover_every_identifier() {
    for id in 0..=u8::MAX {
        let expected = match id {
            alg::P256 | alg::SECP256K1 | alg::SM2 => (32, false, false, false),
            alg::MLDSA44 | alg::MLDSA65 | alg::MLDSA87 => (32, false, false, false),
            alg::MLKEM512 | alg::MLKEM768 | alg::MLKEM1024 => (64, false, false, false),
            alg::P384 => (48, false, false, false),
            alg::P521 => (66, false, false, false),
            alg::RSA2048 => (128, true, false, false),
            alg::RSA3072 => (192, true, false, false),
            alg::RSA4096 => (256, true, false, false),
            alg::ED25519 => (32, false, true, false),
            alg::ED448 => (57, false, true, false),
            alg::X25519 => (32, false, false, true),
            alg::X448 => (56, false, false, true),
            _ => (0, false, false, false),
        };
        assert_eq!(
            (width(id), rsa(id), edwards(id), montgomery(id)),
            expected,
            "algorithm {id}"
        );
    }
}
