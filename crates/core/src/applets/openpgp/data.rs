// SPDX-License-Identifier: Apache-2.0
//! OpenPGP data-object schema; persistence remains in the repository.
use super::domain::{key_role, touch_policy};
use super::repository::{key_meta, state_layout};
use super::wire::{limits, tag};
use super::{
    domain::Algorithm,
    encoding::Writer,
    pin,
    protocol::{AID, OpenPgp},
    repository::{self as repo, io},
};
use crate::platform_api::alg;
use crate::{Platform, platform_api::Record};
use canokey_platform_api::{Device as _, Storage as _};
use canokey_protocol::response::StatusWord as Sw;
// Suffix of the OpenPGP application identifier (AID), before the device serial:
// specification version 3.4, then CanoKey manufacturer ID 0xF1D0 (big-endian).
const CARD_VERSION_AND_MANUFACTURER: &[u8] = &[0x03, 0x04, 0xf1, 0xd0];
const MAX_PIN_LENGTH: u8 = 64;
// OpenPGP Card 3.4, DO 5F52 (ISO 7816 historical bytes). This is card discovery
// metadata, not an event log. Compact-TLV headers encode tag/length in nibbles.
// Preserve the advertised CanoKey card capabilities and operational status.
const HISTORICAL_BYTES: &[u8] = &[
    0x00, // Category indicator: final three bytes contain card status.
    0x31, 0xc5, // Card-service data: compact tag 3, one-byte service flags.
    0x73, // Card capabilities: compact tag 7, three-byte value follows.
    0xc0, // Application selection by full or partial DF name (AID).
    0x01, // Data-coding byte from the OpenPGP card profile.
    0x80, // Command chaining supported; extended-length APDUs not advertised.
    0x05, // Card life-cycle indicator: operational (activated).
    0x90, 0x00, // Card-status word: normal processing.
];
// OpenPGP Card 3.4, DO C0: extended capabilities, returned as a value without
// the C0 tag/length. All two-byte limits below are big-endian byte counts.
const EXTENDED_CAPABILITIES: &[u8] = &[
    0x74, // Flags: GET CHALLENGE (40), key import (20), PW1 mode (10), algorithms (04).
    0x00, // No secure-messaging algorithm (SM).
    0x01,
    0x00, // Maximum GET CHALLENGE response: 256 bytes.
    // Same big-endian certificate byte limit enforced by the command router.
    limits::CERTIFICATE_BYTES.to_be_bytes()[0],
    limits::CERTIFICATE_BYTES.to_be_bytes()[1],
    0x00,
    0xff, // Maximum special data-object content: 255 bytes.
    0x00, // ISO 9564 PIN block format 2 is not supported.
    0x00, // MANAGE SECURITY ENVIRONMENT (MSE) is not supported.
];
#[inline(always)]
fn role_of(value: u16, first: u16) -> usize {
    (value - first) as usize
}
#[inline(always)]
fn ca_fingerprint_offset(tag: u16) -> usize {
    state_layout::CA_FINGERPRINTS
        + role_of(tag, tag::CA_FINGERPRINT_1) * state_layout::FINGERPRINT_BYTES
}
// Fill on first access so storage failures do not precede earlier writer errors.
struct Metadata([Option<[u8; repo::META_LEN]>; key_role::COUNT]);
impl Metadata {
    fn get(
        &mut self,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
        role: usize,
    ) -> Result<&[u8; repo::META_LEN], Sw> {
        if self.0[role].is_none() {
            self.0[role] = Some(repo::meta(p, role)?);
        }
        Ok(self.0[role].as_ref().unwrap())
    }
}
impl OpenPgp {
    fn needs_state(tag: u16) -> bool {
        repo::field(tag).is_some()
            || matches!(
                tag,
                tag::CARDHOLDER
                    | tag::APPLICATION
                    | tag::DISCRETIONARY
                    | tag::PW_STATUS
                    | tag::TOUCH_CACHE
                    | tag::CA_FINGERPRINTS
            )
            || matches!(tag, tag::CA_FINGERPRINT_1..=tag::CA_FINGERPRINT_3)
    }
    #[inline(never)]
    pub(super) fn get(
        &self,
        tag: u16,
        out: &mut [u8],
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<usize, Sw> {
        let mut s = [0; repo::STATE_LEN];
        if Self::needs_state(tag) {
            // State validation checks record length, version, bounded flags
            // and field lengths. Fingerprints remain opaque fixed-size bytes;
            // wrapped DOs share this one validated snapshot.
            repo::state(p, &mut s)?;
        }
        let mut v = Writer::new(out);
        let mut metadata = Metadata([None; key_role::COUNT]);
        if matches!(
            tag,
            tag::CARDHOLDER
                | tag::APPLICATION
                | tag::DISCRETIONARY
                | tag::SECURITY_SUPPORT
                | tag::ALGORITHM_INFORMATION
        ) {
            let start = v.open(tag)?;
            self.emit(tag, &mut v, &s, &mut metadata, p)?;
            v.close(start)?;
        } else {
            self.emit(tag, &mut v, &s, &mut metadata, p)?;
        }
        Ok(v.len)
    }
    fn emit(
        &self,
        tag: u16,
        v: &mut Writer<'_>,
        s: &[u8; repo::STATE_LEN],
        metadata: &mut Metadata,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(), Sw> {
        if let Some((off, _)) = repo::field(tag) {
            return v.bytes(&s[off + 1..off + 1 + s[off] as usize]);
        }
        match tag {
            tag::AID => {
                let mut serial = [0; 4];
                p.device.serial(&mut serial);
                v.bytes(AID)?;
                v.bytes(CARD_VERSION_AND_MANUFACTURER)?;
                v.bytes(&serial)?;
                // Last two bytes of the 16-byte OpenPGP AID are reserved.
                v.bytes(&[0x00, 0x00])
            }
            tag::HISTORICAL_BYTES => v.bytes(HISTORICAL_BYTES),
            // General Feature Management: tag 81, one-byte feature bitmap;
            // bit 0x20 advertises the button used for user-presence checks.
            tag::GENERAL_FEATURES => v.bytes(&[0x81, 0x01, 0x20]),
            tag::EXTENDED_CAPABILITIES => v.bytes(EXTENDED_CAPABILITIES),
            tag::CARDHOLDER | tag::APPLICATION | tag::DISCRETIONARY => {
                let tags: &[u16] = match tag {
                    tag::CARDHOLDER => &[tag::NAME, tag::LANGUAGE, tag::SEX],
                    tag::APPLICATION => &[
                        tag::AID,
                        tag::HISTORICAL_BYTES,
                        tag::GENERAL_FEATURES,
                        tag::DISCRETIONARY,
                    ],
                    _ => &[
                        tag::EXTENDED_CAPABILITIES,
                        tag::ALGORITHM_SIG,
                        tag::ALGORITHM_DEC,
                        tag::ALGORITHM_AUT,
                        tag::PW_STATUS,
                        tag::FINGERPRINTS,
                        tag::CA_FINGERPRINTS,
                        tag::CREATION_TIMES,
                        tag::KEY_INFORMATION,
                        tag::UIF_SIG,
                        tag::UIF_DEC,
                        tag::UIF_AUT,
                    ],
                };
                for &t in tags {
                    let at = v.open(t)?;
                    self.emit(t, v, s, metadata, p)?;
                    v.close(at)?;
                }
                Ok(())
            }
            tag::ALGORITHM_SIG..=tag::ALGORITHM_AUT => {
                let r = role_of(tag, tag::ALGORITHM_SIG);
                let a = Algorithm(metadata.get(p, r)?[key_meta::ALGORITHM]);
                let mut b = [0; super::domain::ATTRIBUTE_BYTES];
                let n = a.attrs(r, &mut b);
                v.bytes(&b[..n])
            }
            tag::PW_STATUS => {
                let pw1 = pin::info(Record::PgpPw1, p)?.retries_remaining;
                let rc = pin::info(Record::PgpRc, p)?.retries_remaining;
                let pw3 = pin::info(Record::PgpPw3, p)?.retries_remaining;
                // PW status: signature-PW1 reuse flag, maximum PW1/RC/PW3
                // lengths (64 bytes each), then their remaining retry counts.
                v.bytes(&[
                    s[state_layout::PW1_REUSE],
                    MAX_PIN_LENGTH,
                    MAX_PIN_LENGTH,
                    MAX_PIN_LENGTH,
                    pw1,
                    rc,
                    pw3,
                ])
            }
            tag::FINGERPRINTS => {
                for r in 0..key_role::COUNT {
                    v.bytes(
                        &metadata.get(p, r)?[key_meta::FINGERPRINT..key_meta::FINGERPRINT_END],
                    )?;
                }
                Ok(())
            }
            tag::CA_FINGERPRINTS => {
                v.bytes(&s[state_layout::CA_FINGERPRINTS..state_layout::CA_FINGERPRINTS_END])
            }
            tag::FINGERPRINT_SIG..=tag::FINGERPRINT_AUT => v.bytes(
                &metadata.get(p, role_of(tag, tag::FINGERPRINT_SIG))?
                    [key_meta::FINGERPRINT..key_meta::FINGERPRINT_END],
            ),
            tag::CA_FINGERPRINT_1..=tag::CA_FINGERPRINT_3 => {
                let at = ca_fingerprint_offset(tag);
                v.bytes(&s[at..at + state_layout::FINGERPRINT_BYTES])
            }
            tag::CREATION_TIMES => {
                for r in 0..key_role::COUNT {
                    v.bytes(&metadata.get(p, r)?[key_meta::CREATED..key_meta::CREATED_END])?;
                }
                Ok(())
            }
            tag::CREATED_SIG..=tag::CREATED_AUT => v.bytes(
                &metadata.get(p, role_of(tag, tag::CREATED_SIG))?
                    [key_meta::CREATED..key_meta::CREATED_END],
            ),
            tag::UIF_SIG..=tag::UIF_AUT => v.bytes(&[
                metadata.get(p, role_of(tag, tag::UIF_SIG))?[key_meta::TOUCH_POLICY],
                touch_policy::BUTTON_INPUT,
            ]),
            tag::KEY_INFORMATION => {
                for r in 0..key_role::COUNT {
                    // KEY INFORMATION uses references 0x01/0x02/0x03 for SIG/DEC/AUT.
                    v.bytes(&[r as u8 + 1, metadata.get(p, r)?[key_meta::ORIGIN]])?;
                }
                Ok(())
            }
            tag::SECURITY_SUPPORT => {
                v.header(tag::SIGNATURE_COUNTER, 3)?;
                v.bytes(
                    &metadata.get(p, key_role::SIGNATURE)?
                        [key_meta::SIGNATURE_COUNTER..key_meta::END],
                )
            }
            tag::TOUCH_CACHE => {
                v.bytes(&s[state_layout::TOUCH_CACHE_SECONDS..state_layout::FLAGS_END])
            }
            tag::ALGORITHM_INFORMATION => {
                for r in 0..key_role::COUNT {
                    for a in (alg::P256..=alg::P521)
                        .map(Algorithm)
                        .filter(|a| a.allowed(r))
                    {
                        let mut b = [0; super::domain::ATTRIBUTE_BYTES];
                        let n = a.attrs(r, &mut b);
                        v.header(tag::ALGORITHM_SIG + r as u16, n)?;
                        v.bytes(&b[..n])?;
                    }
                }
                Ok(())
            }
            _ => Err(Sw::REFERENCE_NOT_FOUND),
        }
    }
    #[inline(never)]
    pub(super) fn put(
        &mut self,
        tag: u16,
        b: &[u8],
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(), Sw> {
        if matches!(tag, tag::ALGORITHM_SIG..=tag::ALGORITHM_AUT) {
            let r = role_of(tag, tag::ALGORITHM_SIG);
            let a = Algorithm::parse(b, r).ok_or(Sw::WRONG_DATA)?;
            let mut m = repo::meta(p, r)?;
            if m[key_meta::ALGORITHM] != a.0 {
                m[key_meta::ALGORITHM] = a.0;
                m[key_meta::ORIGIN] = key_meta::ORIGIN_ABSENT;
                repo::empty_key(p, r, &m)?;
            }
            return Ok(());
        }
        if matches!(tag, tag::FINGERPRINT_SIG..=tag::FINGERPRINT_AUT)
            || matches!(tag, tag::CREATED_SIG..=tag::CREATED_AUT)
            || matches!(tag, tag::UIF_SIG..=tag::UIF_AUT)
        {
            let (r, off, n) = if tag <= tag::FINGERPRINT_AUT {
                (
                    role_of(tag, tag::FINGERPRINT_SIG),
                    key_meta::FINGERPRINT,
                    state_layout::FINGERPRINT_BYTES,
                )
            } else if tag <= tag::CREATED_AUT {
                (
                    role_of(tag, tag::CREATED_SIG),
                    key_meta::CREATED,
                    key_meta::CREATED_END - key_meta::CREATED,
                )
            } else {
                (role_of(tag, tag::UIF_SIG), key_meta::TOUCH_POLICY, 2)
            };
            if b.len() != n {
                return Err(Sw::WRONG_LENGTH);
            }
            let mut m = repo::meta(p, r)?;
            if off == key_meta::TOUCH_POLICY {
                if m[key_meta::TOUCH_POLICY] == touch_policy::FIXED {
                    return Err(Sw::CONDITIONS_NOT_SATISFIED);
                }
                if b[0] > touch_policy::FIXED || b[1] != touch_policy::BUTTON_INPUT {
                    return Err(Sw::WRONG_DATA);
                }
                m[key_meta::TOUCH_POLICY] = b[0];
                self.session.clear_touch();
            } else {
                m[off..off + n].copy_from_slice(b);
            }
            return repo::put_meta(p, r, &m).map_err(Into::into);
        }
        if tag == tag::RESET_CODE {
            if b.is_empty() {
                let limit = pin::info(Record::PgpRc, p)?.retry_limit;
                // An empty RESET CODE is represented by an empty PIN record;
                // RecordPin::create deliberately stores zero remaining tries.
                return pin::create(Record::PgpRc, b, limit, p).map_err(Into::into);
            }
            return pin::change(Record::PgpRc, b, p).map_err(Into::into);
        }
        let mut s = [0; repo::STATE_LEN];
        repo::state(p, &mut s)?;
        let (offset, length);
        if let Some((off, max)) = repo::field(tag) {
            if b.len() > max {
                return Err(Sw::WRONG_LENGTH);
            }
            s[off] = b.len() as u8;
            s[off + 1..off + 1 + max].fill(0);
            s[off + 1..off + 1 + b.len()].copy_from_slice(b);
            (offset, length) = (off, 1 + max);
        } else {
            match tag {
                tag::PW_STATUS => {
                    if b.len() != 1 {
                        return Err(Sw::WRONG_LENGTH);
                    }
                    if b[0] > 1 {
                        return Err(Sw::WRONG_DATA);
                    }
                    s[state_layout::PW1_REUSE] = b[0];
                    (offset, length) = (state_layout::PW1_REUSE, 1);
                }
                tag::TOUCH_CACHE => {
                    if b.len() != 1 {
                        return Err(Sw::WRONG_LENGTH);
                    }
                    s[state_layout::TOUCH_CACHE_SECONDS] = b[0];
                    self.session.clear_touch();
                    (offset, length) = (state_layout::TOUCH_CACHE_SECONDS, 1);
                }
                tag::CA_FINGERPRINT_1..=tag::CA_FINGERPRINT_3 => {
                    if b.len() != state_layout::FINGERPRINT_BYTES {
                        return Err(Sw::WRONG_LENGTH);
                    }
                    let at = ca_fingerprint_offset(tag);
                    s[at..at + state_layout::FINGERPRINT_BYTES].copy_from_slice(b);
                    (offset, length) = (at, state_layout::FINGERPRINT_BYTES);
                }
                _ => return Err(Sw::WRONG_P1P2),
            }
        }
        p.storage
            .replace_at(Record::PgpState, offset as u32, &s[offset..offset + length])
            .map_err(io)
            .map_err(Into::into)
    }
}
