// SPDX-License-Identifier: Apache-2.0
//! ClientPIN record/workspace transaction adapter. Secrets stay in owner backing.
use super::*;
use canokey_ctap::client_pin::operation::{self, AdmissionError, State};

pub(super) struct Operation<'a, 'p, 'w, B: crate::platform_api::Backends> {
    pub session: &'a mut Session,
    pub parameters: &'a mut Parameters,
    pub workspace: &'a mut Workspace<'w>,
    pub platform: &'a mut Platform<'p, B>,
    pub shared: &'a mut [u8; 64],
    pub record: &'a mut [u8; RECORD_BYTES],
}
impl<B: crate::platform_api::Backends> Operation<'_, '_, '_, B> {
    fn replace_pin(&mut self) -> Result<usize, Status> {
        let cp = &mut *self.parameters;
        let w = &mut *self.workspace;
        let p = &mut *self.platform;
        let record = &mut *self.record;
        // The shared secret has two fixed 32-byte halves.
        let aes_key = self.shared[32..].try_into().unwrap();
        let new_len = wire::new_pin_bytes(cp.protocol);
        decrypt(cp.protocol, aes_key, &mut cp.new_pin[..new_len], p)?;
        // Either PIN protocol decrypts to the same fixed-width plaintext.
        let unpadded =
            shared_pin::unpad_pin((&cp.new_pin[..wire::PADDED_PIN_BYTES]).try_into().unwrap());
        let pin = shared_pin::validate_pin(unpadded, usize::from(record[MIN_PIN_LENGTH]))
            .ok_or(Status::PinPolicy)?;
        let count = canokey_protocol::utf8::chars(pin);
        let mut digest = [0x00; 32];
        let hash = p
            .crypto
            .sha256(pin.as_bytes(), &mut digest)
            .map_err(|_| Status::Other);
        // CTAP 2.3 §6.5.5.6: forcePINChange requires a distinct PIN hash.
        if hash.is_ok()
            && record[FLAGS] & FORCE_CHANGE != 0
            && equal(&record[..PIN_HASH_BYTES], &digest[..PIN_HASH_BYTES])
        {
            p.memory.wipe(&mut digest);
            return Err(Status::PinPolicy);
        }
        record[..PIN_HASH_BYTES].copy_from_slice(&digest[..PIN_HASH_BYTES]);
        p.memory.wipe(&mut digest);
        hash?;
        record[RETRIES] = MAX_RETRIES;
        record[PIN_LENGTH] = count as u8;
        record[FLAGS] &= !FORCE_CHANGE;
        super::super::check_cancel(p.device)?;
        save(record, p)?;
        self.session.clear_token(p.memory);
        w.output[0] = 0x00;
        Ok(1)
    }
}
impl<B: crate::platform_api::Backends> operation::Backend for Operation<'_, '_, '_, B> {
    type Error = Status;
    type Output = usize;
    type Shared = ();
    type CurrentPin = ();
    fn admission_error(error: AdmissionError) -> Status {
        match error {
            AdmissionError::AlreadyConfigured => Status::PinAuthInvalid,
            AdmissionError::NotConfigured => Status::PinNotSet,
            AdmissionError::Blocked => Status::PinBlocked,
            AdmissionError::PowerCycleBlocked => Status::PinAuthBlocked,
        }
    }
    fn state(&mut self) -> Result<State, Status> {
        load(self.platform, self.record)?;
        Ok(State {
            configured: self.record[PIN_LENGTH] != 0,
            retries: self.record[RETRIES],
            power_cycle_blocked: self.session.pin_attempts.blocked(),
        })
    }
    fn agree(&mut self) -> Result<(), Status> {
        self.session.decapsulate(
            self.parameters.protocol,
            &self.parameters.agreement,
            self.shared,
            self.workspace,
            self.platform,
        )?;
        // Do not interrupt the retry charge / comparison transaction.
        super::super::check_cancel(self.platform.device)
    }
    fn authenticate_new_pin(&mut self, _: &(), changing: bool) -> Result<(), Status> {
        let cp = &mut *self.parameters;
        let w = &mut *self.workspace;
        let p = &mut *self.platform;
        let shared = &*self.shared;
        let new_len = wire::new_pin_bytes(cp.protocol);
        let hash_len = wire::auth_bytes(cp.protocol);
        w.input[..new_len].copy_from_slice(&cp.new_pin[..new_len]);
        let n = if changing {
            w.input[new_len..new_len + hash_len].copy_from_slice(&cp.pin_hash[..hash_len]);
            new_len + hash_len
        } else {
            new_len
        };
        verify_mac(&shared[..32], &cp.auth[..hash_len], &w.input[..n], p)?;
        Ok(())
    }
    fn prepare_current_pin(&mut self, _: &()) -> Result<(), Status> {
        let cp = &mut *self.parameters;
        let p = &mut *self.platform;
        let record = &mut *self.record;
        // The shared secret has two fixed 32-byte halves.
        let aes_key = self.shared[32..].try_into().unwrap();
        retry::verify(&mut CurrentPin {
            session: self.session,
            parameters: cp,
            record,
            aes_key,
            platform: p,
        })
    }
    fn set_pin(&mut self, _: &()) -> Result<usize, Status> {
        self.replace_pin()
    }
    fn change_pin(&mut self, _: &(), _: &()) -> Result<usize, Status> {
        self.replace_pin()
    }
    fn issue_token(&mut self, _: &(), _: &()) -> Result<usize, Status> {
        let cp = &mut *self.parameters;
        let w = &mut *self.workspace;
        let p = &mut *self.platform;
        let record = &mut *self.record;
        // The shared secret has two fixed 32-byte halves.
        let aes_key = self.shared[32..].try_into().unwrap();
        if record[FLAGS] & FORCE_CHANGE != 0 {
            return Err(if cp.subcommand == wire::GET_TOKEN {
                Status::PinInvalid
            } else {
                Status::PinPolicy
            });
        }
        super::super::check_cancel(p.device)?;
        self.session.clear_token(p.memory);
        self.session
            .pin
            .with_token_secret_mut(|secret| p.crypto.random(secret))
            .map_err(|_| Status::Other)?;
        let n = self
            .session
            .pin
            .token()
            .with_secret(|secret| {
                shared_pin::cipher::encrypt(
                    cipher_protocol(cp.protocol),
                    aes_key,
                    secret,
                    &mut w.output[TOKEN_RESPONSE_HEADER_BYTES..],
                    &mut PinCrypto(p),
                )
            })
            .map_err(cipher_error)?;
        w.output[0] = 0x00;
        w.output[1..TOKEN_RESPONSE_HEADER_BYTES]
            .copy_from_slice(&response::token_prefix(cipher_protocol(cp.protocol)));
        let issued = p.device.now();
        if cp.subcommand == wire::GET_TOKEN_PERMISSIONS && cp.rp_len != 0 {
            self.session.pin.prepare_token_rp(|rp| {
                p.crypto
                    .sha256(&cp.rp[..cp.rp_len], rp)
                    .map_err(|_| Status::Other)
            })?;
        }
        let permissions = if cp.subcommand == wire::GET_TOKEN {
            wire::PERMISSION_RP
        } else {
            cp.permissions
        };
        self.session
            .pin
            .start_token_for_transport(permissions, issued, p.device.contactless());
        Ok(TOKEN_RESPONSE_HEADER_BYTES + n)
    }
}
