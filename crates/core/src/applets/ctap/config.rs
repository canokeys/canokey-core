// SPDX-License-Identifier: Apache-2.0
//! Authenticator policy updates use one compact atomic PIN/policy record.
use super::{Session, Status, envelope::Parameters, pin};
use crate::config::authenticator_config as wire;
use crate::{platform_api::Platform, runtime::workspace::Workspace};
use canokey_platform_api::{Crypto as _, Memory as _};

impl Session {
    #[inline(never)]
    pub(super) fn configure(
        &mut self,
        params: &Parameters,
        w: &mut Workspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<usize, Status> {
        let mut record = [0; pin::RECORD_BYTES];
        pin::load(p, &mut record)?;
        let result = (|| {
            let configured = record[pin::PIN_LENGTH] != 0;
            let always_uv = record[pin::FLAGS] & pin::ALWAYS_UV != 0;
            let disabling_always_uv_without_pin =
                params.subcommand == wire::TOGGLE_ALWAYS_UV && !configured && always_uv;
            if (configured || always_uv) && !disabling_always_uv_without_pin {
                if params.auth_len == 0 {
                    return Err(Status::PuatRequired);
                }
                if params.protocol == 0 {
                    return Err(Status::MissingParameter);
                }
                self.authorize(
                    params.protocol,
                    &params.auth[..params.auth_len],
                    &params.message[params.start..params.len],
                    pin::PERMISSION_CONFIG,
                    None,
                    p,
                )?;
            }
            match params.subcommand {
                wire::TOGGLE_ALWAYS_UV => record[pin::FLAGS] ^= pin::ALWAYS_UV,
                wire::SET_MIN_PIN => {
                    let minimum = params.minimum.unwrap_or(record[pin::MIN_PIN_LENGTH]);
                    if minimum < record[pin::MIN_PIN_LENGTH] {
                        return Err(Status::PinPolicy);
                    }
                    if params.force && !configured {
                        return Err(Status::PinNotSet);
                    }
                    if params.force || (configured && minimum > record[pin::PIN_LENGTH]) {
                        record[pin::FLAGS] |= pin::FORCE_CHANGE;
                    }
                    record[pin::MIN_PIN_LENGTH] = minimum;
                    if let Some(count) = params.rp_count {
                        record[pin::RP_HASHES..].fill(0);
                        record[pin::FLAGS] = (record[pin::FLAGS] & pin::RETRY_MASK)
                            | ((count as u8) << pin::RP_HASH_COUNT_SHIFT);
                        for (&(offset, len), out) in params.rps[..count]
                            .iter()
                            .zip(record[pin::RP_HASHES..].chunks_exact_mut(32))
                        {
                            let rp =
                                &params.message[usize::from(offset)..usize::from(offset + len)];
                            p.crypto
                                .sha256(rp, out.try_into().unwrap())
                                .map_err(|_| Status::Other)?;
                        }
                    }
                }
                wire::ENABLE_LONG_TOUCH_FOR_RESET => {
                    // CTAP 2.3 §6.11.5 leaves an already enabled policy untouched.
                    if record[pin::FLAGS] & pin::LONG_RESET != 0 {
                        return Ok(());
                    }
                    record[pin::FLAGS] |= pin::LONG_RESET;
                }
                _ => return Err(Status::InvalidParameter),
            }
            pin::save(&record, p)?;
            if record[pin::FLAGS] & pin::FORCE_CHANGE != 0 {
                self.clear_token(p.memory);
            }
            Ok(())
        })();
        p.memory.wipe(&mut record);
        result?;
        w.output[0] = 0x00;
        Ok(1)
    }
}

#[cfg(test)]
mod tests;
