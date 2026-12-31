// SPDX-License-Identifier: Apache-2.0
use super::{
    Secret,
    wire::{ins::INS_RESET_RETRY_COUNTER, reference},
};
use crate::mechanisms::pin::{self as mechanism, VerifyMode};
use crate::{Platform, platform_api::Record};
use canokey_platform_api::Storage as _;
use canokey_protocol::{apdu::Header, response::StatusWord as Sw};
// One atomic disk record contains both secrets and their retry counters.
const FORMAT_VERSION: u8 = 1;
const VERSION: usize = 0;
const PIN_REMAINING: usize = 1;
const PUK_REMAINING: usize = 2;
const PIN_LIMIT: usize = 3;
const PUK_LIMIT: usize = 4;
const PIN_VALUE: usize = 5;
const VALUE_BYTES: usize = 8;
const PUK_VALUE: usize = PIN_VALUE + VALUE_BYTES;
const STATE_LEN: usize = PUK_VALUE + VALUE_BYTES;
// SP 800-73pt1-5 Table 4 caps PIN retries. PUK retries are issuer-defined.
const MAX_PIN_RETRIES: u8 = 10;
const MAX_PUK_RETRIES: u8 = 15;
pub(super) const RETRIES: u8 = 3;
const MIN_PIN_DIGITS: usize = 6;
const PIN_PADDING: u8 = 0xff;
const PIN: &[u8; VALUE_BYTES] = b"123456\xff\xff";
const PUK: &[u8; VALUE_BYTES] = b"12345678";

pub(super) fn valid_limits(pin: u8, puk: u8) -> bool {
    matches!(pin, 1..=MAX_PIN_RETRIES) && matches!(puk, 1..=MAX_PUK_RETRIES)
}

// SP 800-73pt2-5 §2.4.3. Scan the whole field even for stored PINs
// so the position of the first padding byte never ends the scan.
fn valid_pin(pin: &[u8]) -> bool {
    let mut valid = pin.len() == VALUE_BYTES;
    let mut padding = false;
    for (i, &byte) in pin.iter().enumerate() {
        let pad = byte == PIN_PADDING;
        valid &= (!padding & byte.is_ascii_digit()) | (pad & (i >= MIN_PIN_DIGITS));
        padding = pad;
    }
    valid
}

// Only an explicit VERIFY supplies a fresh grant for PIN Always
// (SP 800-73pt1-5 §3.2.1). No grant is serialized.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum PinGrant {
    None,
    Session,
    Fresh,
}

pub(super) struct Pins {
    pub grant: PinGrant,
    pub pin_tries: u8,
    pub puk_tries: u8,
    pub pin_limit: u8,
    pub puk_limit: u8,
    pub pin_default: bool,
    pub puk_default: bool,
    available: bool,
}

enum Operation<'a> {
    Verify,
    ChangePin(&'a [u8]),
    ChangePuk(&'a [u8]),
    ResetRetry(&'a [u8]),
}

impl Pins {
    pub const fn new() -> Self {
        Self {
            grant: PinGrant::None,
            pin_tries: 0,
            puk_tries: 0,
            pin_limit: 0,
            puk_limit: 0,
            pin_default: false,
            puk_default: false,
            available: false,
        }
    }

    pub fn verified(&self) -> bool {
        self.grant != PinGrant::None
    }

    pub fn consume_fresh_grant(&mut self) {
        if self.grant == PinGrant::Fresh {
            self.grant = PinGrant::Session;
        }
    }

    pub fn reset(&mut self) {
        self.grant = PinGrant::None;
    }

    fn invalidate(&mut self) -> Sw {
        self.available = false;
        self.reset();
        Sw::UNABLE_TO_PROCESS
    }

    fn refresh(&mut self, bytes: &[u8; STATE_LEN]) {
        self.pin_tries = bytes[PIN_REMAINING];
        self.puk_tries = bytes[PUK_REMAINING];
        self.pin_limit = bytes[PIN_LIMIT];
        self.puk_limit = bytes[PUK_LIMIT];
        self.pin_default = crate::mechanisms::equal(&bytes[PIN_VALUE..PUK_VALUE], PIN);
        self.puk_default = crate::mechanisms::equal(&bytes[PUK_VALUE..], PUK);
        self.available = true;
    }

    fn save(
        &mut self,
        bytes: &[u8; STATE_LEN],
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(), Sw> {
        if let Err(error) = p.storage.replace(Record::PivState, bytes) {
            // An uncertain write may have committed. Require reinstallation.
            self.invalidate();
            return Err(super::repository::space(error));
        }
        self.refresh(bytes);
        Ok(())
    }

    pub fn defaults(
        &mut self,
        pin_limit: u8,
        puk_limit: u8,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(), Sw> {
        self.reset();
        let mut record = Secret::new(p.memory);
        let bytes = &mut record.bytes;
        bytes[..PIN_VALUE].copy_from_slice(&[
            FORMAT_VERSION,
            pin_limit,
            puk_limit,
            pin_limit,
            puk_limit,
        ]);
        bytes[PIN_VALUE..PUK_VALUE].copy_from_slice(PIN);
        bytes[PUK_VALUE..].copy_from_slice(PUK);
        self.save(bytes, p)
    }

    fn load(
        &mut self,
        bytes: &mut [u8; STATE_LEN],
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(), Sw> {
        match p.storage.load(Record::PivState, bytes) {
            Ok(STATE_LEN)
                if bytes[VERSION] == FORMAT_VERSION
                    && valid_limits(bytes[PIN_LIMIT], bytes[PUK_LIMIT])
                    && bytes[PIN_REMAINING] <= bytes[PIN_LIMIT]
                    && bytes[PUK_REMAINING] <= bytes[PUK_LIMIT]
                    && valid_pin(&bytes[PIN_VALUE..PUK_VALUE]) =>
            {
                self.refresh(bytes);
                Ok(())
            }
            _ => Err(self.invalidate()),
        }
    }

    pub fn install(
        &mut self,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(), Sw> {
        self.reset();
        let mut record = Secret::new(p.memory);
        self.load(&mut record.bytes, p)
    }

    pub(super) fn ready(&self) -> Result<(), Sw> {
        if self.available {
            Ok(())
        } else {
            Err(Sw::UNABLE_TO_PROCESS)
        }
    }

    fn reference(h: Header, allow_puk: bool) -> Result<bool, Sw> {
        mechanism::reference(h.p2, reference::PIN, reference::PUK)
            .filter(|puk| !*puk || allow_puk)
            .ok_or(Sw::REFERENCE_NOT_FOUND)
    }

    #[inline(never)]
    fn authenticate(
        &mut self,
        op: Operation<'_>,
        input: &[u8],
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<u32, Sw> {
        use crate::mechanisms::pin::{Credential, Error};
        let (value, counter, limit_index) = match op {
            Operation::ChangePuk(_) | Operation::ResetRetry(_) => {
                (PUK_VALUE..STATE_LEN, PUK_REMAINING, PUK_LIMIT)
            }
            Operation::Verify | Operation::ChangePin(_) => {
                (PIN_VALUE..PUK_VALUE, PIN_REMAINING, PIN_LIMIT)
            }
        };
        let mut record = Secret::new(p.memory);
        let bytes = &mut record.bytes;
        self.load(bytes, p)?;
        // A blocked credential takes precedence. Format errors (0x6A80) must
        // preserve authorization and counters (SP 800-73pt2-5 §§3.2.1–3.2.3).
        if bytes[counter] == 0 {
            return Err(Sw::AUTHENTICATION_BLOCKED);
        }
        let valid = match op {
            Operation::Verify => valid_pin(input),
            Operation::ChangePin(new) => valid_pin(input) && valid_pin(new),
            Operation::ChangePuk(_) => true,
            Operation::ResetRetry(new) => valid_pin(new),
        };
        if !valid {
            return Err(Sw::WRONG_DATA);
        }
        let limit = bytes[limit_index];
        let result = Credential::new(bytes, value, counter, limit).and_then(|mut credential| {
            credential.verify(input, &mut |record| {
                p.storage
                    .replace_at(
                        Record::PivState,
                        counter as u32,
                        core::slice::from_ref(&record[counter]),
                    )
                    .map_err(|_| Error::Persistence)
            })
        });
        self.pin_tries = bytes[PIN_REMAINING];
        self.puk_tries = bytes[PUK_REMAINING];
        result.map_err(|error| match error {
            Error::Persistence => self.invalidate(),
            #[cfg(any(feature = "admin", feature = "openpgp"))]
            Error::NoSpace => Sw::NOT_ENOUGH_MEMORY,
            #[cfg(any(feature = "admin", feature = "openpgp"))]
            Error::Length => Sw::WRONG_LENGTH,
            Error::Blocked => Sw::AUTHENTICATION_BLOCKED,
            Error::Retries(n) => {
                // A failed RESET charges the PUK but revokes the PIN grant.
                if !matches!(op, Operation::ChangePuk(_)) {
                    self.reset();
                }
                Sw::retries(n)
            }
        })?;

        // Mutate the same validated record only after both retry commits.
        match op {
            Operation::Verify => {
                self.grant = PinGrant::Fresh;
                return Ok(0);
            }
            Operation::ChangePuk(new) => bytes[PUK_VALUE..].copy_from_slice(new),
            Operation::ChangePin(new) | Operation::ResetRetry(new) => {
                bytes[PIN_REMAINING] = self.pin_limit;
                bytes[PIN_VALUE..PUK_VALUE].copy_from_slice(new);
            }
        }
        self.save(bytes, p)?;
        // RESET preserves ordinary PIN access but replaces the verified PIN.
        match op {
            Operation::ChangePin(_) => self.grant = PinGrant::Session,
            Operation::ResetRetry(_) => self.consume_fresh_grant(),
            _ => {}
        }
        Ok(0)
    }

    #[inline(never)]
    pub(super) fn verify(
        &mut self,
        h: Header,
        data: &[u8],
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<u32, Sw> {
        let mode = mechanism::verify_mode(h.p1, data.is_empty()).ok_or(Sw::WRONG_P1P2)?;
        Self::reference(h, false)?;
        self.ready()?;
        match mode {
            VerifyMode::Logout if data.is_empty() => {
                self.reset();
                Ok(0)
            }
            VerifyMode::Query if self.verified() => Ok(0),
            VerifyMode::Query => Err(Sw::retries(self.pin_tries)),
            VerifyMode::Authenticate if data.len() == VALUE_BYTES => {
                self.authenticate(Operation::Verify, data, p)
            }
            _ => Err(Sw::WRONG_LENGTH),
        }
    }

    #[inline(never)]
    pub(super) fn change(
        &mut self,
        h: Header,
        data: &[u8],
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<u32, Sw> {
        if h.p1 != 0x00 {
            return Err(Sw::WRONG_P1P2);
        }
        // CHANGE selects the credential to verify and replace. RESET RETRY
        // targets the PIN but authenticates the first eight bytes as the PUK.
        let reset = h.ins == INS_RESET_RETRY_COUNTER;
        let puk = Self::reference(h, !reset)?;
        let (old, new) = mechanism::split_change(data, VALUE_BYTES, Some(VALUE_BYTES))
            .ok_or(Sw::WRONG_LENGTH)?;
        let op = if reset {
            Operation::ResetRetry(new)
        } else if puk {
            Operation::ChangePuk(new)
        } else {
            Operation::ChangePin(new)
        };
        self.ready()?;
        self.authenticate(op, old, p)
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
