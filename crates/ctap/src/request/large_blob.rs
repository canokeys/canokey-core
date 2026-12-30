// SPDX-License-Identifier: Apache-2.0
//! authenticatorLargeBlobs field admission (CTAP 2.1 §6.10). The product picks
//! the fragment capacity and stored-array limit, and owns the durable upload.
use super::stream::{Key, consume_cbor_body, is_cbor_container, skip_cbor_event};
use crate::client_pin::{Protocol, auth_bytes};
use canokey_protocol::cbor::Event;
use core::num::{NonZeroU8, NonZeroU16};

pub trait Error: super::Error {
    const LARGE_BLOB_FULL: Self;
}
impl Error for crate::status::Status {
    const LARGE_BLOB_FULL: Self = Self::LargeBlobFull;
}

// Canonical empty serialized array plus its SHA-256 prefix.
pub const EMPTY: [u8; 17] = [
    0x80, 0x76, 0xbe, 0x8b, 0x52, 0x8d, 0x00, 0x75, 0xf7, 0xaa, 0xe9, 0x8d, 0x6f, 0xa5, 0x7a, 0x6d,
    0x3c,
];
#[repr(C)]
pub struct Parameters<const FRAGMENT: usize> {
    pub operation: Operation,
    pub offset: u16,
    pub total: Option<NonZeroU16>,
    pub protocol: u8,
    pub auth_len: Option<NonZeroU8>,
    pub bytes: [u8; FRAGMENT],
    pub auth: [u8; 32],
}
/// Byte counts of a read or of the fragment being written.
pub enum Operation {
    Get(u16),
    Set(u16),
}
impl<const FRAGMENT: usize> Parameters<FRAGMENT> {
    pub const fn new() -> Self {
        Self {
            operation: Operation::Get(0),
            offset: 0,
            total: None,
            protocol: 0,
            auth_len: None,
            bytes: [0; FRAGMENT],
            auth: [0; 32],
        }
    }
}
pub struct Fields<E: Error, const FRAGMENT: usize, const LIMIT: u16> {
    pub params: Parameters<FRAGMENT>,
    get_seen: bool,
    set_seen: bool,
    offset_seen: bool,
    length_seen: bool,
    started: bool,
    previous: Option<Key<E>>,
    key: Option<Option<i8>>,
    skip: u8,
    body: Option<(i8, usize)>,
}
impl<E: Error, const FRAGMENT: usize, const LIMIT: u16> Fields<E, FRAGMENT, LIMIT> {
    pub const fn new() -> Self {
        Self {
            params: Parameters::new(),
            get_seen: false,
            set_seen: false,
            offset_seen: false,
            length_seen: false,
            started: false,
            previous: None,
            key: None,
            skip: 0,
            body: None,
        }
    }
    /// Check the field combinations of the complete map.
    #[inline(always)]
    pub fn finish(&self) -> Result<(), E> {
        if !self.offset_seen || self.get_seen == self.set_seen {
            return Err(E::INVALID_PARAMETER);
        }
        if self.get_seen {
            if self.length_seen || self.params.auth_len.is_some() || self.params.protocol != 0 {
                return Err(E::INVALID_PARAMETER);
            }
        } else {
            if self.params.offset == 0 {
                // The decoder rejects lengths above LIMIT before storing them.
                if !self
                    .params
                    .total
                    .is_some_and(|n| usize::from(n.get()) >= EMPTY.len())
                {
                    return Err(E::INVALID_PARAMETER);
                }
            } else if self.length_seen {
                return Err(E::INVALID_PARAMETER);
            }
            if let Some(length) = self.params.auth_len
                && self.params.protocol != 0
                && usize::from(length.get()) != auth_bytes(self.params.protocol)
            {
                return Err(E::INVALID_PARAMETER);
            }
        }
        Ok(())
    }

    /// Forget the admitted request, so a second finish cannot publish it.
    #[inline(always)]
    pub fn discard(&mut self) {
        self.offset_seen = false;
    }
    pub fn event(&mut self, event: &Event<'_>) -> Result<(), E> {
        if !self.started {
            if !matches!(event, Event::Map(_)) {
                return Err(E::UNEXPECTED_TYPE);
            }
            self.started = true;
            return Ok(());
        }
        if skip_cbor_event(&mut self.skip, event)? {
            return Ok(());
        }
        if let Some((key, _)) = self.body {
            let target: &mut [u8] = if key == 2 {
                &mut self.params.bytes
            } else {
                &mut self.params.auth
            };
            consume_cbor_body(event, &mut self.body, target)?;
            return Ok(());
        }
        let Some(key) = self.key.take() else {
            if matches!(event, Event::End) {
                return Ok(());
            }
            let key = Key::ordered(event, &mut self.previous)?;
            self.key = Some(key);
            return Ok(());
        };
        match key {
            Some(key @ (1 | 3 | 4 | 6)) => {
                let Event::Unsigned(n) = *event else {
                    return Err(E::UNEXPECTED_TYPE);
                };
                if key == 1 && n > FRAGMENT as u64 {
                    return Err(E::INVALID_LENGTH);
                }
                if key == 4 && n > u64::from(LIMIT) {
                    return Err(E::LARGE_BLOB_FULL);
                }
                let n = u16::try_from(n).map_err(|_| E::INVALID_PARAMETER)?;
                match key {
                    1 => {
                        self.get_seen = true;
                        self.params.operation = Operation::Get(n);
                    }
                    3 => {
                        self.offset_seen = true;
                        self.params.offset = n;
                    }
                    4 => {
                        self.length_seen = true;
                        self.params.total = NonZeroU16::new(n);
                    }
                    _ => {
                        if n != Protocol::One as u16 && n != Protocol::Two as u16 {
                            return Err(E::INVALID_PARAMETER);
                        }
                        self.params.protocol = n as u8;
                    }
                }
            }
            Some(key @ (2 | 5)) => {
                let Event::Bytes(n) = *event else {
                    return Err(E::UNEXPECTED_TYPE);
                };
                if key == 2 {
                    if usize::from(n) > FRAGMENT {
                        return Err(E::INVALID_LENGTH);
                    }
                    self.set_seen = true;
                    self.params.operation = Operation::Set(n);
                } else {
                    if n != Protocol::One.auth_bytes() as u16
                        && n != Protocol::Two.auth_bytes() as u16
                    {
                        return Err(E::INVALID_PARAMETER);
                    }
                    self.params.auth_len = NonZeroU8::new(n as u8);
                }
                self.body = Some((key, 0));
            }
            _ => {
                if is_cbor_container(event) {
                    self.skip = 1;
                }
            }
        }
        Ok(())
    }
}
