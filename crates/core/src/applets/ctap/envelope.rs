// SPDX-License-Identifier: Apache-2.0
//! Shared authenticated envelope. Keep input at its received offsets and
//! authenticate only the exact parameter map, with an in-place prefix.
use super::{Command, Status};
pub(super) use canokey_ctap::request::envelope::PREFIX;

const MESSAGE: usize = PREFIX + super::MAX_REQUEST - 1;
pub(super) type Parameters = canokey_ctap::request::envelope::Parameters<Status, MESSAGE>;
type Fields = canokey_ctap::request::envelope::Fields<Status, MESSAGE>;

pub struct Parser {
    decoder: super::request_decoder::RequestDecoder,
    fields: Fields,
    offset: usize,
    has_body: bool,
}
impl Parser {
    pub const fn new(command: u8) -> Self {
        Self {
            decoder: super::request_decoder::RequestDecoder::new(),
            fields: Fields::new(command),
            offset: 0,
            has_body: false,
        }
    }
    // Share this parser across HID and APDU callers on size-constrained targets.
    #[inline(never)]
    pub fn consume(&mut self, bytes: &[u8]) {
        self.has_body |= !bytes.is_empty();
        let f = &mut self.fields;
        let start = PREFIX + self.offset;
        let Some(dest) = f
            .params
            .message
            .get_mut(start..)
            .and_then(|tail| tail.get_mut(..bytes.len()))
        else {
            self.decoder
                .consume(bytes, &mut |_, _| Err(Status::InvalidCbor));
            return;
        };
        dest.copy_from_slice(bytes);
        if !self.decoder.consume(bytes, &mut |event, offset| {
            f.event(event, usize::from(offset))
        }) {
            return;
        }
        self.offset += bytes.len();
    }
    pub(crate) fn clear(&mut self, memory: &(impl crate::platform_api::Memory + ?Sized)) {
        memory.wipe(&mut self.fields.params.message);
        memory.wipe(&mut self.fields.params.auth);
    }
    #[inline(never)]
    pub fn finish(&mut self) -> Result<Command, Status> {
        // Preserve the legacy bare authenticatorConfig command status.
        if self.fields.command == super::CONFIG && !self.has_body {
            return Err(Status::UnhandledRequest);
        }
        self.decoder.finish()?;
        let p = &mut self.fields.params;
        if !self.fields.subcommand_seen {
            return Err(Status::MissingParameter);
        }
        if self.fields.command == super::CONFIG {
            // CTAP 2.3 §6.11 checks support before PIN authorization.
            if !crate::config::authenticator_config::SUPPORTED.contains(&p.subcommand) {
                return Err(Status::InvalidParameter);
            }
            // A missing protocol is reported by configure when authorization is required.
            if p.auth_len != 0
                && p.protocol != 0
                && p.auth_len != super::wire::pin_protocol::auth_bytes(p.protocol)
            {
                return Err(Status::InvalidParameter);
            }
        }
        // Keep the parameter map at its received offset. The reserved prefix
        // plus the now-dead envelope header provide room for authentication.
        p.start = self.fields.start.unwrap_or(0);
        p.len = PREFIX + self.fields.end.unwrap_or(0);
        let prefix = &mut p.message[p.start..p.start + PREFIX];
        prefix[..32].fill(0xff);
        prefix[32] = super::CONFIG;
        prefix[33] = p.subcommand;
        // Transfer once before choosing the command tag, avoiding a large
        // branch-local temporary with the pinned Thumb-1 compiler.
        let params = self.fields.params;
        // This parser is consumed logically; a second finish must not publish
        // stale metadata. Clear the copied authentication bytes without building
        // another full Parameters value and resetting every semantic field.
        self.clear(&canokey_platform_api::default_memory());
        self.fields.subcommand_seen = false;
        Ok(if self.fields.command == super::CONFIG {
            Command::Config(params)
        } else {
            Command::Management(params)
        })
    }
}

#[cfg(test)]
mod tests;
