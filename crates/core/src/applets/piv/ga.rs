// SPDX-License-Identifier: Apache-2.0
//! Nested GENERAL AUTHENTICATE decoder. Long values are emitted immediately.
use super::wire::{ga_field, ga_tag};
use canokey_protocol::{
    response::StatusWord as Sw,
    tlv::length::{Feed, LengthState},
};
// Callback contract: Some(length) announces a field (including empty fields);
// None delivers the next borrowed value chunk. Consumers must not retain it.
type Emit<'a> = dyn FnMut(u8, Option<usize>, &[u8]) -> Result<(), Sw> + 'a;
#[derive(Clone, Copy)]
struct Field {
    offset: u16,
    length: u16,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    OuterTag,
    OuterLength,
    Tag,
    Length,
    Value,
}
pub struct Ga {
    decoder: Decoder,
    fields: [Option<Field>; ga_field::COUNT],
    pub used: usize,
}
impl Ga {
    pub const fn new() -> Self {
        Self {
            decoder: Decoder {
                phase: Phase::OuterTag,
                length: LengthState::Initial,
                remaining: 0,
                tag: 0,
                value_remaining: 0,
            },
            fields: [None; ga_field::COUNT],
            used: 0,
        }
    }
    pub fn feed(&mut self, bytes: &[u8], out: &mut [u8]) -> Result<(), Sw> {
        self.decoder.feed(bytes, &mut |tag, length, b| {
            if let Some(n) = length {
                let field = &mut self.fields[ga_field::index(tag).ok_or(Sw::WRONG_DATA)?];
                if field.is_some() {
                    return Err(Sw::WRONG_DATA);
                }
                if n > out.len() - self.used {
                    return Err(Sw::WRONG_LENGTH);
                }
                // The decoder limits the entire template value to a u16.
                *field = Some(Field {
                    offset: self.used as u16,
                    length: n as u16,
                });
            } else {
                out[self.used..self.used + b.len()].copy_from_slice(b);
                self.used += b.len();
            }
            Ok(())
        })
    }
    pub fn field<'a>(&self, index: usize, input: &'a [u8]) -> Option<&'a [u8]> {
        let field = self.fields.get(index).copied().flatten()?;
        let start = usize::from(field.offset);
        input.get(start..start + usize::from(field.length))
    }
    pub fn events(&mut self, bytes: &[u8], emit: &mut Emit<'_>) -> Result<(), Sw> {
        self.decoder.feed(bytes, emit)
    }
    pub fn finish(&self) -> Result<(), Sw> {
        if self.decoder.phase != Phase::Tag || self.decoder.remaining != 0 {
            return Err(Sw::WRONG_LENGTH);
        }
        Ok(())
    }
}

// Streaming consumers validate field order and duplicates. Only classic GA
// stores ranges so that its handlers can access fields in any order.
struct Decoder {
    phase: Phase,
    length: LengthState,
    // Bytes left in the 7C value, including nested TLV headers.
    remaining: u16,
    tag: u8,
    value_remaining: u16,
}
impl Decoder {
    fn feed(&mut self, mut bytes: &[u8], emit: &mut Emit<'_>) -> Result<(), Sw> {
        while !bytes.is_empty() {
            if self.phase == Phase::Value {
                let n = usize::from(self.value_remaining).min(bytes.len());
                emit(self.tag, None, &bytes[..n])?;
                self.remaining -= n as u16;
                self.value_remaining -= n as u16;
                bytes = &bytes[n..];
                if self.value_remaining == 0 {
                    self.phase = Phase::Tag;
                }
                continue;
            }
            let b = bytes[0];
            bytes = &bytes[1..];
            if matches!(self.phase, Phase::Tag | Phase::Length) {
                self.remaining = self.remaining.checked_sub(1).ok_or(Sw::WRONG_LENGTH)?;
            }
            match self.phase {
                Phase::OuterTag if b == ga_tag::TEMPLATE => self.phase = Phase::OuterLength,
                Phase::OuterTag => return Err(Sw::WRONG_DATA),
                Phase::Tag => {
                    self.tag = b;
                    self.phase = Phase::Length;
                }
                Phase::OuterLength | Phase::Length => match self.length.feed(b) {
                    Feed::Invalid => return Err(Sw::WRONG_DATA),
                    Feed::More => (),
                    Feed::Complete(n) => {
                        if self.phase == Phase::OuterLength {
                            self.remaining = n;
                        } else {
                            if n > self.remaining {
                                return Err(Sw::WRONG_LENGTH);
                            }
                            emit(self.tag, Some(usize::from(n)), &[])?;
                            self.value_remaining = n;
                            if n != 0 {
                                self.phase = Phase::Value;
                                continue;
                            }
                        }
                        self.phase = Phase::Tag;
                    }
                },
                Phase::Value => unreachable!("value chunks are handled above"),
            }
        }
        Ok(())
    }
}
