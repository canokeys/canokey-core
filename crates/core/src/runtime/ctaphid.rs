// SPDX-License-Identifier: Apache-2.0
//! CanoKey input ownership and parsing over the shared CTAPHID session.
use super::engine::HidLease;
use canokey_platform_api::RequestLimits;
use canokey_protocol::ctaphid::{self as wire, Error, REPORT_SIZE};
use canokey_transport::ctaphid::{Backend, Completion, Profile, Response, Session};

pub use canokey_transport::ctaphid::preserves_context;
const INLINE: usize = canokey_transport::ctaphid::INLINE_CONTROL_BYTES;
/// Staging lasts from begin to close. A complete CBOR frame also borrows
/// Core from begin_request until response completion or abort. Control
/// traffic such as a long PING uses only the staging loan.
pub trait Scratch {
    type Limits: RequestLimits;
    fn webauthn_enabled(&mut self) -> bool {
        true
    }
    /// Available staging bytes; the wire message limit applies independently.
    fn capacity(&self) -> usize;
    /// Inline controls and envelopes rejected before parsing preserve applet scratch.
    fn begin(&mut self, use_pke: bool, preserve_context: bool) -> Result<(), Error>;
    fn write(&mut self, offset: usize, bytes: &[u8]) -> Result<(), Error>;
    fn read(&mut self, offset: usize, bytes: &mut [u8]) -> Result<(), Error>;
    /// Close a successfully acquired staging loan.
    fn close(&mut self);
    /// Backends with a single request lifetime also close inline requests.
    /// A staging-only backend has nothing to return for inline input.
    fn close_inline(&mut self) {
        self.close();
    }
    /// Parser storage aliases the core's existing session workspace.
    fn begin_request(&mut self) -> Result<HidLease, Error>;
    fn consume_request(&mut self, lease: &HidLease, bytes: &[u8]) -> Result<(), Error>;
    /// Source is closed before execution; response reads never reexecute crypto.
    fn finish_request(&mut self, lease: &HidLease, cid: u32) -> Result<usize, Error>;
    /// Trigger the indication without parsing a command over retained output.
    fn wink(&mut self, cid: u32);
    fn read_response(
        &mut self,
        lease: &HidLease,
        offset: usize,
        out: &mut [u8],
    ) -> Result<(), Error>;
    fn close_response(&mut self, lease: HidLease);
}

pub struct CanoKey;
impl Profile for CanoKey {
    const DEVICE_VERSION: [u8; 3] = crate::release::CTAPHID_DEVICE;
    const CAPABILITIES: u8 = 0x0d; // WINK, CBOR and NMSG.
    const REGISTERED_CHANNELS: bool = false;
    const WRAP_CHANNELS: bool = true;
    const INCLUSIVE_TIMEOUT: bool = false;
    const CANCEL_DURING_RECEIVE: bool = false;
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Storage {
    Released,
    Inline,
    Pke,
}
struct Input {
    storage: Storage,
    inline: [u8; INLINE],
    lease: Option<HidLease>,
}
impl Input {
    const fn new() -> Self {
        Self {
            storage: Storage::Released,
            inline: [0x00; INLINE],
            lease: None,
        }
    }
    #[inline(never)]
    fn close_request(&mut self, scratch: &mut impl Scratch) {
        if self.storage != Storage::Released {
            // Inline holds either a complete request or the last PKE read.
            canokey_platform_api::MemoryBackend.wipe(&mut self.inline);
            if self.storage == Storage::Pke {
                scratch.close();
            } else {
                scratch.close_inline();
            }
            self.storage = Storage::Released;
        }
    }
}
pub struct Transport {
    session: Session<CanoKey>,
    input: Input,
}
impl Default for Transport {
    fn default() -> Self {
        Self::new()
    }
}
impl Transport {
    pub const fn new() -> Self {
        Self {
            session: Session::new(),
            input: Input::new(),
        }
    }
    pub fn active(&self) -> bool {
        self.session.active()
    }
    pub fn reset(&mut self, scratch: &mut impl Scratch) {
        self.session.reset(&mut Adapter {
            input: &mut self.input,
            scratch,
        });
    }
    pub fn completed(&mut self, scratch: &mut impl Scratch) {
        self.session.completed(&mut Adapter {
            input: &mut self.input,
            scratch,
        });
    }
    pub fn receive(
        &mut self,
        bytes: &[u8; REPORT_SIZE],
        tick: u32,
        output: &mut [u8; REPORT_SIZE],
        scratch: &mut impl Scratch,
    ) -> bool {
        self.session.receive(
            bytes,
            tick,
            output,
            &mut Adapter {
                input: &mut self.input,
                scratch,
            },
        )
    }
    pub fn timeout(
        &mut self,
        now: u32,
        output: &mut [u8; REPORT_SIZE],
        scratch: &mut impl Scratch,
    ) -> bool {
        self.session.timeout(
            now,
            output,
            &mut Adapter {
                input: &mut self.input,
                scratch,
            },
        )
    }
    pub fn transmit(&mut self, output: &mut [u8; REPORT_SIZE], scratch: &mut impl Scratch) -> bool {
        self.session.transmit(
            output,
            &mut Adapter {
                input: &mut self.input,
                scratch,
            },
        )
    }
}
struct Adapter<'a, S: Scratch> {
    input: &'a mut Input,
    scratch: &'a mut S,
}
impl<S: Scratch> Backend for Adapter<'_, S> {
    fn reset(&mut self) {
        self.input.close_request(self.scratch);
        if let Some(lease) = self.input.lease.take() {
            self.scratch.close_response(lease);
        }
    }

    fn begin(&mut self, command: u8, length: usize, _cid: u32) -> Result<(), Error> {
        if !matches!(command, wire::PING | wire::CBOR | wire::WINK | wire::CANCEL) {
            return Err(Error::Command);
        }
        if length > S::Limits::CTAP_REQUEST_MAX_BYTES
            || (length > INLINE && length > self.scratch.capacity())
        {
            return Err(Error::Length);
        }
        let pke = length > INLINE;
        self.scratch
            .begin(pke, preserves_context(command, length))?;
        self.input.storage = if pke { Storage::Pke } else { Storage::Inline };
        Ok(())
    }
    fn write(&mut self, offset: usize, bytes: &[u8]) -> Result<(), Error> {
        if self.input.storage == Storage::Pke {
            self.scratch.write(offset, bytes)
        } else {
            self.input.inline[offset..offset + bytes.len()].copy_from_slice(bytes);
            Ok(())
        }
    }

    #[inline(never)]
    fn finish(&mut self, command: u8, mut total: usize, cid: u32) -> Result<usize, Error> {
        let scratch = &mut *self.scratch;
        if command == wire::CANCEL {
            // Idle/late CANCEL payloads have no reply and never enter Core.
            self.input.close_request(scratch);
            return Ok(0);
        }
        if command == wire::WINK {
            // WINK consumes and ignores its admitted payload.
            self.input.close_request(scratch);
            scratch.wink(cid);
            total = 0;
        }
        if command == wire::CBOR {
            if !scratch.webauthn_enabled() {
                return Err(Error::Command);
            }
            if total == 0 {
                return Err(Error::Length);
            }
            // Also close parser state if a staged read fails.
            let lease = self.input.lease.insert(scratch.begin_request()?);
            if self.input.storage == Storage::Pke {
                for offset in (0..total).step_by(INLINE) {
                    let n = INLINE.min(total - offset);
                    scratch.read(offset, &mut self.input.inline[..n])?;
                    scratch.consume_request(lease, &self.input.inline[..n])?;
                }
            } else {
                scratch.consume_request(lease, &self.input.inline[..total])?;
            }
            self.input.close_request(scratch);
            total = scratch.finish_request(self.input.lease.as_ref().ok_or(Error::Other)?, cid)?;
        }
        Ok(total)
    }
}

impl<S: Scratch> Response for Adapter<'_, S> {
    fn read(&mut self, offset: usize, output: &mut [u8]) -> Result<(), Error> {
        if let Some(lease) = &self.input.lease {
            self.scratch.read_response(lease, offset, output)
        } else if self.input.storage == Storage::Pke {
            self.scratch.read(offset, output)
        } else {
            output.copy_from_slice(&self.input.inline[offset..offset + output.len()]);
            Ok(())
        }
    }
    fn abort(&mut self, _receiving: bool) {
        self.reset();
    }
}
impl<S: Scratch> Completion for Adapter<'_, S> {
    fn complete(&mut self, _cid: u32) {
        self.reset();
    }
}
