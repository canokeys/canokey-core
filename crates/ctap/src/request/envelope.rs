// SPDX-License-Identifier: Apache-2.0
//! Field admission shared by authenticatorConfig and credential management.
//! Values stay at their received offsets behind the authentication prefix.
use super::{
    credential::RP_ID_MAX,
    stream::{Key, is_cbor_container, skip_cbor_event},
};
use crate::{config::Command, management};
use canokey_protocol::cbor::Event;
use core::num::NonZeroU8;

/// Authenticated prefix: 32 bytes 0xFF, then command and subcommand.
pub const PREFIX: usize = 32 + 1 + 1;

pub trait Error: management::Error {
    const KEY_STORE_FULL: Self;
}
impl Error for crate::status::Status {
    const KEY_STORE_FULL: Self = Self::NoSpace;
}

// Keep semantic fields together before the large byte buffer. Thumb-1 can
// address them without rebuilding offsets past the entire request each time.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Parameters<E: management::Error, const MESSAGE: usize> {
    pub len: usize,
    pub start: usize,
    pub subcommand: u8,
    pub protocol: u8,
    pub auth_len: usize,
    pub minimum: Option<u8>,
    pub force: bool,
    pub rps: [(u16, u16); 4],
    pub rp_count: Option<usize>,
    pub management: management::stream::Parsed<E>,
    pub auth: [u8; 32],
    pub message: [u8; MESSAGE],
}
impl<E: management::Error, const MESSAGE: usize> Parameters<E, MESSAGE> {
    pub const fn new() -> Self {
        Self {
            message: [0; MESSAGE],
            len: PREFIX,
            start: 0,
            subcommand: 0,
            protocol: 0,
            auth: [0; 32],
            auth_len: 0,
            minimum: None,
            force: false,
            rps: [(0, 0); 4],
            rp_count: None,
            management: management::stream::Parsed::new(),
        }
    }
}
pub struct Fields<E: Error, const MESSAGE: usize> {
    pub params: Parameters<E, MESSAGE>,
    started: bool,
    pub subcommand_seen: bool,
    pub command: u8,
    previous: Option<Key<E>>,
    key: Option<Option<i8>>,
    depth: u8,
    skip: u8,
    auth_offset: Option<usize>,
    pub start: Option<usize>,
    pub end: Option<usize>,
    param_key: Option<Option<i8>>,
    param_previous: Option<Key<E>>,
    // An active array stores its next index plus one.
    rp_array: Option<NonZeroU8>,
    management: management::stream::Parser<E, PREFIX>,
}
impl<E: Error, const MESSAGE: usize> Fields<E, MESSAGE> {
    pub const fn new(command: u8) -> Self {
        Self {
            command,
            params: Parameters::new(),
            started: false,
            subcommand_seen: false,
            previous: None,
            key: None,
            depth: 0,
            skip: 0,
            auth_offset: None,
            start: None,
            end: None,
            param_key: None,
            param_previous: None,
            rp_array: None,
            management: management::stream::Parser::new(),
        }
    }
    pub fn event(&mut self, event: &Event<'_>, offset: usize) -> Result<(), E> {
        if !self.started {
            if !matches!(event, Event::Map(_)) {
                return Err(E::UNEXPECTED_TYPE);
            }
            self.started = true;
            return Ok(());
        }
        if let Some(pos) = self.auth_offset {
            match *event {
                Event::Data(bytes) => {
                    self.params.auth[pos..pos + bytes.len()].copy_from_slice(bytes);
                    self.auth_offset = Some(pos + bytes.len());
                }
                Event::End => self.auth_offset = None,
                _ => return Err(E::INVALID_CBOR),
            }
            return Ok(());
        }
        if self.depth != 0 {
            let skipped = skip_cbor_event(&mut self.skip, event)?;
            if !skipped && self.start.is_some() && self.end.is_none() {
                if self.command == Command::Config as u8 {
                    self.parameter(event, offset)?;
                } else {
                    self.management.event(
                        &mut self.params.management,
                        &self.params.message,
                        event,
                        self.depth,
                        offset,
                    );
                }
            }
            match *event {
                Event::Map(_) | Event::Array(_) | Event::Bytes(_) | Event::Text(_) => {
                    self.depth += 1
                }
                Event::End => {
                    self.depth -= 1;
                    if self.depth == 0 && self.start.is_some() && self.end.is_none() {
                        self.end = Some(offset);
                    }
                }
                _ => (),
            }
            return Ok(());
        }
        let Some(key) = self.key.take() else {
            if matches!(event, Event::End) {
                return Ok(());
            }
            let key = Key::ordered(event, &mut self.previous)?;
            self.key = Some(key);
            if key == Some(2) {
                self.start = Some(offset);
            }
            return Ok(());
        };
        match key {
            Some(1) => match *event {
                Event::Unsigned(n) => {
                    self.subcommand_seen = true;
                    self.params.subcommand = management::subcommand(n)?
                }
                _ => return Err(E::UNEXPECTED_TYPE),
            },
            Some(2) => {
                if !matches!(event, Event::Map(_)) {
                    return Err(E::UNEXPECTED_TYPE);
                }
                self.depth = 1;
            }
            Some(3) => match *event {
                Event::Unsigned(n) => {
                    self.params.protocol = management::protocol(n)?;
                }
                Event::Negative(_) => return Err(E::INVALID_PARAMETER),
                _ => return Err(E::UNEXPECTED_TYPE),
            },
            Some(4) => match *event {
                Event::Bytes(n) => {
                    management::auth_length(usize::from(n))?;
                    self.params.auth_len = usize::from(n);
                    self.auth_offset = Some(0);
                }
                _ => return Err(E::UNEXPECTED_TYPE),
            },
            _ => {
                if is_cbor_container(event) {
                    self.depth = 1;
                    self.skip = 1;
                }
            }
        }
        Ok(())
    }
    fn parameter(&mut self, event: &Event<'_>, offset: usize) -> Result<(), E> {
        if let Some(next) = self.rp_array.filter(|_| self.depth == 2) {
            match *event {
                Event::Text(n) => {
                    if usize::from(n) > RP_ID_MAX {
                        return Err(E::INVALID_LENGTH);
                    }
                    let index = usize::from(next.get() - 1);
                    self.params.rps[index] = ((PREFIX + offset) as u16, n);
                    // The parser bounds the array to four elements.
                    self.rp_array = next.checked_add(1);
                }
                Event::End => {
                    self.params.rp_count = Some(usize::from(next.get() - 1));
                    self.rp_array = None;
                }
                _ => return Err(E::UNEXPECTED_TYPE),
            }
        }
        if self.depth != 1 {
            return Ok(());
        }
        let Some(key) = self.param_key.take() else {
            if matches!(event, Event::End) {
                return Ok(());
            }
            let key = Key::ordered(event, &mut self.param_previous)?;
            self.param_key = Some(key);
            return Ok(());
        };
        match key {
            Some(1) => match *event {
                Event::Unsigned(n) if n <= 63 => self.params.minimum = Some(n as u8),
                Event::Unsigned(_) | Event::Negative(_) => return Err(E::INVALID_PARAMETER),
                _ => return Err(E::UNEXPECTED_TYPE),
            },
            Some(2) => match *event {
                Event::Array(n) if n <= 4 => {
                    self.rp_array = Some(NonZeroU8::MIN);
                }
                Event::Array(_) => return Err(E::KEY_STORE_FULL),
                _ => return Err(E::UNEXPECTED_TYPE),
            },
            Some(3) => match *event {
                Event::Bool(b) => self.params.force = b,
                _ => return Err(E::UNEXPECTED_TYPE),
            },
            _ => {
                if is_cbor_container(event) {
                    self.skip = 1;
                }
            }
        }
        Ok(())
    }
}
