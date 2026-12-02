// SPDX-License-Identifier: Apache-2.0
//! Length-delimited credential record shared by ADMIN and OpenPGP.
use super::{Credential, Error};
use crate::{Platform, platform_api::Record};
use canokey_platform_api::{Memory as _, Storage as _};
const PIN_CAPACITY: usize = 64;
const FORMAT_VERSION: u8 = 1;
const VERSION: usize = 0;
const LENGTH: usize = 1;
const REMAINING: usize = 2;
const RETRY_LIMIT: usize = 3;
const VALUE: usize = 4;
const SIZE: usize = VALUE + PIN_CAPACITY;

/// Public record metadata only; reading it never grants PIN authorization.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct PinInfo {
    pub length_bytes: usize,
    pub retries_remaining: u8,
    pub retry_limit: u8,
}

pub(crate) struct RecordPin {
    pub id: Record,
    pub stored_min: u8,
    pub fixed_limit: Option<u8>,
}
impl RecordPin {
    fn valid(&self, b: &[u8; SIZE]) -> Result<(), Error> {
        if b[VERSION] != FORMAT_VERSION
            || b[LENGTH] < self.stored_min
            || b[LENGTH] > PIN_CAPACITY as u8
            || b[RETRY_LIMIT] == 0
            || b[REMAINING] > b[RETRY_LIMIT]
            || (b[LENGTH] == 0 && b[REMAINING] != 0)
            || self
                .fixed_limit
                .is_some_and(|limit| b[RETRY_LIMIT] != limit)
        {
            return Err(Error::Persistence);
        }
        Ok(())
    }
    fn load(
        &self,
        b: &mut [u8; SIZE],
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(), Error> {
        let n = p.storage.load(self.id, b).map_err(|_| Error::Persistence)?;
        if n < VALUE || n != VALUE + b[LENGTH] as usize {
            return Err(Error::Persistence);
        }
        self.valid(b)
    }
    #[inline(never)]
    fn with_record<T, B: crate::platform_api::Backends>(
        &self,
        p: &mut Platform<'_, B>,
        f: impl FnOnce(&mut [u8; SIZE], &mut Platform<'_, B>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let mut b = [0; SIZE];
        let result = self.load(&mut b, p).and_then(|()| f(&mut b, p));
        p.memory.wipe(&mut b);
        result
    }
    pub(crate) fn create(
        &self,
        value: &[u8],
        limit: u8,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(), Error> {
        if value.len() < self.stored_min as usize || value.len() > PIN_CAPACITY {
            return Err(Error::Length);
        }
        if limit == 0 || self.fixed_limit.is_some_and(|n| n != limit) {
            return Err(Error::Persistence);
        }
        let mut b = [0; SIZE];
        b[..VALUE].copy_from_slice(&[
            FORMAT_VERSION,
            value.len() as u8,
            if value.is_empty() { 0 } else { limit },
            limit,
        ]);
        b[VALUE..VALUE + value.len()].copy_from_slice(value);
        let result = p
            .storage
            .replace(self.id, &b[..VALUE + value.len()])
            .map_err(|error| {
                if error == canokey_platform_api::StorageError::NoSpace {
                    Error::NoSpace
                } else {
                    Error::Persistence
                }
            });
        p.memory.wipe(&mut b);
        result
    }
    #[cfg(feature = "admin")]
    pub(crate) fn install(
        &self,
        default: &[u8],
        limit: u8,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(), Error> {
        let mut b = [0; SIZE];
        let result = crate::mechanisms::storage::load_or_else(
            p,
            self.id,
            &mut b,
            |b, n| {
                if n >= VALUE && n == VALUE + b[LENGTH] as usize {
                    self.valid(b)
                } else {
                    Err(Error::Persistence)
                }
            },
            |_, p| self.create(default, limit, p),
            |_| Error::Persistence,
        );
        p.memory.wipe(&mut b);
        result
    }
    pub(crate) fn info(
        &self,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<PinInfo, Error> {
        self.with_record(p, |b, _| {
            Ok(PinInfo {
                length_bytes: b[LENGTH] as usize,
                retries_remaining: b[REMAINING],
                retry_limit: b[RETRY_LIMIT],
            })
        })
    }
    #[inline(never)]
    pub(crate) fn verify(
        &self,
        input: &[u8],
        min: usize,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(), Error> {
        self.with_record(p, |b, p| {
            // OpenPGP checks blocking before input length; ADMIN prechecks length.
            if b[REMAINING] == 0 {
                return Err(Error::Blocked);
            }
            if input.len() < min || input.len() > PIN_CAPACITY {
                return Err(Error::Length);
            }
            let length = b[LENGTH] as usize;
            let limit = b[RETRY_LIMIT];
            // load/valid proved the value bounds and retry policy. REMAINING
            // is outside VALUE.., so this child module can construct the view
            // without rechecking it or exposing an unchecked applet API.
            Credential {
                bytes: b,
                value: VALUE..VALUE + length,
                counter: REMAINING,
                limit,
            }
            .verify(input, &mut |bytes| {
                p.storage
                    .replace_at(self.id, REMAINING as u32, &bytes[REMAINING..REMAINING + 1])
                    .map_err(|_| Error::Persistence)
            })
        })
    }
    pub(crate) fn change(
        &self,
        value: &[u8],
        min: usize,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(), Error> {
        if value.len() < min || value.len() > PIN_CAPACITY {
            return Err(Error::Length);
        }
        let limit = self.info(p)?.retry_limit;
        self.create(value, limit, p)
    }
    #[cfg(feature = "openpgp")]
    pub(crate) fn retry_limit(
        &self,
        limit: u8,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(), Error> {
        if limit == 0 || self.fixed_limit.is_some_and(|n| n != limit) {
            return Err(Error::Persistence);
        }
        self.with_record(p, |b, p| {
            b[RETRY_LIMIT] = limit;
            b[REMAINING] = if b[LENGTH] == 0 { 0 } else { limit };
            p.storage
                .replace_at(self.id, REMAINING as u32, &b[REMAINING..VALUE])
                .map_err(|_| Error::Persistence)
        })
    }
}
