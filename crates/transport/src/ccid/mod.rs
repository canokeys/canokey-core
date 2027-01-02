// SPDX-License-Identifier: Apache-2.0
//! Main-loop single-slot CCID. IRQs own endpoint packets, not this state.
mod frame;
mod profile;
use canokey_protocol::{apdu, ccid::*};
use core::marker::PhantomData;
use frame::{Fragment, Frame};
pub use profile::ShortApdu;

pub const EXTENSION_INTERVAL: u16 = 500;
pub const RECEIVE_TIMEOUT_MS: u32 = 2000;
const MIN_REPLY_BYTES: usize = 2;
const SHORT_FRAME_LIMIT: u32 = {
    assert!(apdu::SHORT_FRAME_BYTES <= u32::MAX as usize);
    #[allow(clippy::cast_possible_truncation)]
    let limit = apdu::SHORT_FRAME_BYTES as u32;
    limit
};

// Drop the parser frame before entering the deeper applet call chain.
#[inline(never)]
fn is_short_apdu(input: &[u8]) -> bool {
    apdu::parse(input).is_ok_and(|command| !command.info.extended)
}

/// Pure product validation and card identity; no application or IO references.
pub trait Policy {
    const ATR: &'static [u8];
    const PARAMETERS: &'static [u8];
    const SUCCESS_ERROR: u8;
    const WRITE_PARAMETERS: bool;
    fn validate(header: &[u8; HEADER], receive_error: u8) -> u8;
}
/// The main loop alone calls this capability. Reception reserves transport
/// ownership without entering the APDU consumer or revoking the previous APDU
/// context. Only a complete, valid short envelope may commit and reach exchange.
pub trait Backend {
    /// A control ABORT targets the slot, independent of the command bSeq.
    fn abort_pending(&self) -> bool {
        false
    }
    /// Called once after validating a complete bounded XfrBlock header.
    /// Admission reserves a transport owner without preempting its applet state.
    fn admit(&mut self) -> bool {
        true
    }
    /// Commit a complete short APDU after the final ownership check and before
    /// the facade chooses its reply allocation.
    fn commit(&mut self) -> bool {
        true
    }
    fn reset(&mut self);
    /// Release this transport's RX reservation after completion, timeout or reset.
    /// This is idempotent and must not cancel the previous applet input/output,
    /// selection or authorization. Slot/bus resets use reset instead.
    fn release(&mut self) {}
    /// Timestamp after execution, including any wait for a time extension IN.
    /// Clock-free backends do not service output deadlines.
    fn reply_time(&self) -> u32 {
        0
    }
    fn slot_power(&mut self) -> bool {
        self.reset();
        true
    }
    fn exchange(&mut self, input: &[u8], output: &mut [u8]) -> Result<usize, ()>;
    fn arm(&mut self, _header: &[u8; HEADER], _interval: u16) {}
    fn disarm(&mut self) {}
}
struct NoBackend {
    admitted: bool,
}
impl Backend for NoBackend {
    fn admit(&mut self) -> bool {
        self.admitted
    }
    fn reset(&mut self) {}
    fn exchange(&mut self, _input: &[u8], _output: &mut [u8]) -> Result<usize, ()> {
        Err(())
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Idle,
    Receiving,
    Queued,
    Reply,
    InFlight,
}
// Private volatile state: keep byte metadata before the buffered APDU so
// Thumb-1 can address it directly. This is neither a wire nor an exported ABI.
#[repr(C)]
pub struct Transport<P: Policy> {
    frame: Frame,
    last: u32,
    reply_len: u16,
    phase: Phase,
    error: u8,
    active: bool,
    refused: bool,
    committed: bool,
    policy: PhantomData<P>,
    input: [u8; apdu::SHORT_FRAME_BYTES],
}
impl<P: Policy> Default for Transport<P> {
    fn default() -> Self {
        Self::new()
    }
}
impl<P: Policy> Transport<P> {
    pub const fn new() -> Self {
        Self {
            frame: Frame::new(),
            last: 0,
            input: [0x00; apdu::SHORT_FRAME_BYTES],
            reply_len: 0,
            phase: Phase::Idle,
            error: 0x00,
            active: false,
            refused: false,
            committed: false,
            policy: PhantomData,
        }
    }
    pub fn reset(&mut self, backend: &mut impl Backend) {
        backend.disarm();
        backend.release();
        backend.reset();
        self.input.fill(0x00);
        self.frame = Frame::new();
        self.phase = Phase::Idle;
        self.active = false;
        self.committed = false;
    }
    pub fn completed_transaction(&self) -> bool {
        self.phase == Phase::Idle
    }
    pub fn can_receive(&self) -> bool {
        matches!(self.phase, Phase::Idle | Phase::Receiving)
    }
    pub fn receiving(&self) -> bool {
        self.phase == Phase::Receiving
    }
    pub fn queued(&self) -> bool {
        self.phase == Phase::Queued
    }
    #[inline(never)]
    pub fn needs_apdu_buffer(&self) -> bool {
        self.committed
    }
    pub fn owns_reply_buffer(&self) -> bool {
        matches!(self.phase, Phase::Reply | Phase::InFlight) && self.needs_apdu_buffer()
    }
    pub fn apdu_in_flight(&self) -> bool {
        self.phase == Phase::InFlight && self.needs_apdu_buffer()
    }
    pub fn presence_reply(&self) -> bool {
        self.phase == Phase::Reply && self.frame.header[0] == SLOT_STATUS
    }
    /// Reassemble the envelope before asking the facade to reserve an owner.
    /// The admission callback runs once, only for a valid bounded XfrBlock;
    /// refusal remains latched while its declared body is drained. A partial
    /// header must neither preempt another transport nor claim application IO.
    pub fn receive_at(&mut self, bytes: &[u8], now: u32, backend: &mut impl Backend) {
        if bytes.is_empty() || !self.can_receive() {
            return;
        }
        if self.timeout(now, backend) {
            return;
        }
        self.last = now;
        if self.phase == Phase::Idle {
            self.frame = Frame::new();
            self.error = 0x00;
            self.refused = false;
            self.committed = false;
            self.phase = Phase::Receiving;
        }
        let error = &mut self.error;
        let input = &mut self.input;
        let refused = &mut self.refused;
        let mut store = !*refused && *error == 0x00 && self.frame.header[0] == TRANSFER;
        let trailing = self.frame.feed(bytes, |fragment| match fragment {
            Fragment::Header(header) => {
                let length = payload_length(header);
                // Header admission can reserve a transport owner, but cannot
                // borrow applet input. Its previous state survives until a
                // complete short APDU reaches exchange.
                let header_error = if header[0] == TRANSFER && length > SHORT_FRAME_LIMIT {
                    BAD_LENGTH
                } else {
                    0x00
                };
                *error = P::validate(header, header_error);
                store = header[0] == TRANSFER && *error == 0x00;
                if store {
                    *refused = backend.abort_pending() || !backend.admit();
                    store = !*refused;
                }
            }
            Fragment::Body { offset, bytes } => {
                if store && *error == 0x00 {
                    input[offset..offset + bytes.len()].copy_from_slice(bytes);
                }
            }
        });
        if trailing != 0 {
            self.error = BAD_LENGTH;
        }
        if self.frame.complete() {
            self.phase = Phase::Queued;
        }
    }
    /// Commit ownership after reception and before the facade selects a reply
    /// allocation or calls execute. Reply and IN retain the committed selection.
    pub fn prepare(&mut self, hid_busy: bool, backend: &mut impl Backend) {
        if self.phase != Phase::Queued {
            return;
        }
        self.committed = !hid_busy
            && self.frame.header[0] == TRANSFER
            && !self.refused
            && self.error == 0x00
            && is_short_apdu(&self.input[..self.frame.length() as usize])
            && !backend.abort_pending()
            && backend.commit();
    }
    // Keep APDU dispatch and its locals off unrelated main-loop paths.
    #[inline(never)]
    pub fn execute(&mut self, hid_busy: bool, backend: &mut impl Backend, output: &mut [u8]) {
        if self.phase != Phase::Queued {
            return;
        }
        assert!(
            output.len()
                >= if self.needs_apdu_buffer() {
                    HEADER + apdu::SHORT_REPLY_BYTES
                } else {
                    HEADER + P::ATR.len().max(P::PARAMETERS.len())
                }
        );
        let header = &self.frame.header;
        let command = header[0];
        let slot = header[SLOT_OFFSET];
        let sequence = header[SEQUENCE_OFFSET];
        let mut error = P::validate(header, self.error);
        let mut unsupported = false;
        let mut length = 0;
        if error == 0 && backend.abort_pending() {
            error = CMD_ABORTED;
        }
        if error == 0x00 {
            match command {
                ABORT => error = CMD_ABORTED, // No control half by the deadline.
                POWER_ON | POWER_OFF => {
                    if hid_busy || !backend.slot_power() {
                        error = SLOT_BUSY;
                    } else {
                        self.active = command == POWER_ON;
                        if self.active {
                            output[HEADER..HEADER + P::ATR.len()].copy_from_slice(P::ATR);
                            length = P::ATR.len();
                        }
                    }
                }
                SLOT_STATUS => {}
                TRANSFER => {
                    if self.refused || hid_busy {
                        // HID controls can start after header admission. Check
                        // the current owner again before entering the backend.
                        output[HEADER..HEADER + MIN_REPLY_BYTES].copy_from_slice(&[0x64, 0x00]);
                        length = MIN_REPLY_BYTES;
                    } else {
                        let input = &self.input[..self.frame.length() as usize];
                        if !is_short_apdu(input) {
                            output[HEADER..HEADER + MIN_REPLY_BYTES].copy_from_slice(&[0x67, 0x00]);
                            length = MIN_REPLY_BYTES;
                        } else if !self.committed {
                            output[HEADER..HEADER + MIN_REPLY_BYTES].copy_from_slice(&[0x64, 0x00]);
                            length = MIN_REPLY_BYTES;
                        } else {
                            backend.arm(&extension(slot, sequence), EXTENSION_INTERVAL);
                            let result = if backend.abort_pending() {
                                Err(())
                            } else {
                                backend.exchange(input, &mut output[HEADER..])
                            };
                            backend.disarm();
                            match result {
                                Ok(reply_bytes)
                                    if (MIN_REPLY_BYTES..=apdu::SHORT_REPLY_BYTES)
                                        .contains(&reply_bytes) =>
                                {
                                    length = reply_bytes;
                                    self.active = true;
                                }
                                _ => error = HARDWARE,
                            }
                        }
                    }
                }
                GET_PARAMETERS | RESET_PARAMETERS | SET_PARAMETERS
                    if command == GET_PARAMETERS || P::WRITE_PARAMETERS =>
                {
                    output[HEADER..HEADER + P::PARAMETERS.len()].copy_from_slice(P::PARAMETERS);
                    length = P::PARAMETERS.len();
                }
                _ => unsupported = true,
            }
        }
        backend.release();
        self.finish_reply(output, length, error, unsupported);
        self.last = backend.reply_time();
    }

    /// The bulk half may be observed first. Bound the wait for EP0 so a
    /// lone bulk command cannot block this slot indefinitely.
    pub fn waiting_for_abort(&self, now: u32) -> bool {
        self.queued()
            && self.frame.header[0] == ABORT
            && self.error == 0
            && now.wrapping_sub(self.last) < RECEIVE_TIMEOUT_MS
    }

    /// CCID 1.1 §5.3.1. Apply the latest control request immediately before
    /// posting the first IN packet. Already posted replies finish unchanged.
    /// Only a successful matching SlotStatus submission consumes the request.
    pub fn apply_abort(&mut self, sequence: u8, output: &mut [u8]) -> bool {
        let header = &self.frame.header;
        if self.phase != Phase::Reply || header[SLOT_OFFSET] != 0 {
            return false;
        }
        let paired = header[0] == ABORT && self.error == 0 && header[SEQUENCE_OFFSET] == sequence;
        let error = if paired { 0 } else { CMD_ABORTED };
        self.write_header(output, 0, error, false);
        paired
    }

    /// HID progress may already hold the application. Accept only a complete
    /// slot poll and issue its control reply without any backend capability.
    pub fn queue_slot_status(
        &mut self,
        header: &[u8; HEADER],
        now: u32,
        output: &mut [u8],
    ) -> bool {
        if output.len() < HEADER
            || !self.completed_transaction()
            || header[0] != SLOT_STATUS
            || payload_length(header) != 0
        {
            return false;
        }
        self.frame.header = *header;
        self.finish_reply(output, 0, P::validate(header, 0), false);
        self.last = now;
        true
    }

    fn finish_reply(&mut self, output: &mut [u8], length: usize, error: u8, unsupported: bool) {
        self.input.fill(0x00);
        self.write_header(output, length, error, unsupported);
    }

    fn write_header(&mut self, output: &mut [u8], length: usize, error: u8, unsupported: bool) {
        let slot = self.frame.header[SLOT_OFFSET];
        let sequence = self.frame.header[SEQUENCE_OFFSET];
        let kind = response_type(self.frame.header[0]);
        let status = if slot != 0x00 {
            ICC_ABSENT
        } else {
            u8::from(!self.active)
        } | if error != 0x00 || unsupported {
            COMMAND_FAILED
        } else {
            0x00
        };
        response(
            (&mut output[..HEADER]).try_into().unwrap(),
            kind,
            u32::try_from(length).unwrap(),
            slot,
            sequence,
            status,
            if error == 0x00 && !unsupported {
                P::SUCCESS_ERROR
            } else {
                error
            },
            u8::from(kind == PARAMETERS),
        );
        // APDU replies are short. Keep the legacy 16-bit cursor semantics
        // for custom profiles that provide their own ATR or parameters.
        #[allow(clippy::cast_possible_truncation)]
        let reply_len = (HEADER + length) as u16;
        self.reply_len = reply_len;
        self.phase = Phase::Reply;
    }
    /// In-flight bytes are owned by the facade's separate endpoint lease.
    pub fn reply<'a>(&self, output: &'a [u8]) -> Option<&'a [u8]> {
        (self.phase == Phase::Reply).then(|| &output[..usize::from(self.reply_len)])
    }
    /// Expiry alone never releases a controller-owned reply.
    pub fn reply_expired(&self, now: u32, limit: u32) -> bool {
        matches!(self.phase, Phase::Reply | Phase::InFlight) && now.wrapping_sub(self.last) >= limit
    }
    pub fn in_flight(&self) -> bool {
        self.phase == Phase::InFlight
    }
    pub fn submitted(&mut self) {
        self.phase = Phase::InFlight;
    }
    pub fn completed(&mut self) {
        if self.phase == Phase::InFlight {
            self.phase = Phase::Idle;
            self.committed = false;
        }
    }
}
impl<P: Policy> Transport<P> {
    pub fn idle(&self, _now: u32) -> bool {
        self.completed_transaction()
    }
    /// Clock-free caller: receive at tick zero. USB facades use the timestamped
    /// receive_at entry point and service timeout from their loop.
    pub fn receive(&mut self, bytes: &[u8]) {
        self.receive_admitted(bytes, true);
    }
    /// Admission is sampled when the complete header arrives. Once refused,
    /// later packets cannot publish this request into another owner's workspace.
    pub fn receive_admitted(&mut self, bytes: &[u8], admitted: bool) {
        if bytes.is_empty() || !self.can_receive() {
            return;
        }
        self.receive_at(bytes, 0, &mut NoBackend { admitted });
    }
}
impl<P: Policy> Transport<P> {
    /// Expiry revokes a live RX owner, but a known envelope must still drain
    /// its declared body before one error reply. Reinterpreting its late tail
    /// as another header could otherwise execute unauthenticated power/APDUs.
    /// Return true only when an incomplete header was discarded.
    #[inline(never)]
    pub fn timeout(&mut self, now: u32, backend: &mut impl Backend) -> bool {
        if self.receiving()
            && self.error == 0x00
            && !self.refused
            && now.wrapping_sub(self.last) >= RECEIVE_TIMEOUT_MS
        {
            backend.release();
            self.input.fill(0x00);
            if !self.frame.has_header() {
                self.phase = Phase::Idle;
                return true;
            }
            self.error = BAD_LENGTH;
        }
        false
    }
}

// FIDO asynchronous APDU: CLA 80, INS 11, P1 00=status/11=cancel,
// P2 00, with optional short Le 00. Replies carry a CTAP reason and SW.
const POLL_INS: u8 = 0x11;
const CANCEL_P1: u8 = 0x11;
const POLL_PREFIX_BYTES: usize = 5;
const POLL_REPLY_BYTES: usize = 3;
const CANCEL_REPLY: [u8; POLL_REPLY_BYTES] = [0x2d, 0x90, 0x00];
const UP_REPLY: [u8; POLL_REPLY_BYTES] = [canokey_protocol::ctaphid::STATUS_UPNEEDED, 0x91, 0x00];
const PROCESSING_REPLY: [u8; POLL_REPLY_BYTES] =
    [canokey_protocol::ctaphid::STATUS_PROCESSING, 0x91, 0x00];
/// Transport-only status/cancel while an application owns its request/output.
/// Reuse the same envelope drain mechanism; retain only a five-byte prefix.
/// No Backend or application borrow can enter this path.
pub struct Polling<P: Policy> {
    frame: Frame,
    prefix: [u8; POLL_PREFIX_BYTES],
    last: u32,
    draining: bool,
    pub ended: bool,
    pub cancelled: bool,
    policy: PhantomData<P>,
}
impl<P: Policy> Default for Polling<P> {
    fn default() -> Self {
        Self::new()
    }
}
impl<P: Policy> Polling<P> {
    pub const fn new() -> Self {
        Self {
            frame: Frame::new(),
            prefix: [0x00; POLL_PREFIX_BYTES],
            last: 0,
            draining: false,
            ended: false,
            cancelled: false,
            policy: PhantomData,
        }
    }
    pub fn receiving(&self) -> bool {
        self.frame.started()
    }
    pub fn feed(
        &mut self,
        bytes: &[u8],
        now: u32,
        waiting: bool,
        output: &mut [u8; HEADER + POLL_REPLY_BYTES],
    ) -> Option<usize> {
        if self.receiving() && now.wrapping_sub(self.last) >= RECEIVE_TIMEOUT_MS {
            self.prefix.fill(0x00);
            // Preserve the declared boundary and sequence until the late body
            // is drained. A partial header has no trusted length to drain.
            if self.frame.has_header() {
                self.draining = true;
            } else {
                // Match Transport::timeout: drop the packet that exposed the
                // expired header instead of parsing its suffix as a command.
                self.frame = Frame::new();
                return None;
            }
        }
        self.last = now;
        let prefix = &mut self.prefix;
        let trailing = self.frame.feed(bytes, |fragment| {
            if let Fragment::Body { offset, bytes } = fragment
                && !self.draining
                && offset < prefix.len()
            {
                let length = bytes.len().min(prefix.len() - offset);
                prefix[offset..offset + length].copy_from_slice(&bytes[..length]);
            }
        });
        if !self.frame.complete() {
            return None;
        }
        let header = &self.frame.header;
        let command = header[0];
        let length = self.frame.length();
        let slot = header[SLOT_OFFSET];
        let kind = response_type(command);
        let receive_error = if self.draining || trailing != 0 {
            BAD_LENGTH
        } else {
            0x00
        };
        let mut error = P::validate(header, receive_error);
        let mut reply_bytes = 0;
        if error == 0x00 {
            error = SLOT_BUSY;
            match command {
                POWER_OFF if length == 0 => {
                    self.ended = true;
                    error = 0x00;
                }
                SLOT_STATUS if length == 0 => {
                    error = 0x00;
                }
                TRANSFER if matches!(length, 4 | 5) && header[8..10] == [0x00, 0x00] => {
                    let apdu = &self.prefix;
                    if apdu[0] == apdu::CLA_FIDO
                        && apdu[1] == POLL_INS
                        && matches!(apdu[2], 0x00 | CANCEL_P1)
                        && apdu[3] == 0x00
                        && (length == 4 || apdu[4] == 0x00)
                    {
                        self.cancelled |= apdu[2] == CANCEL_P1;
                        error = 0x00;
                        reply_bytes = POLL_REPLY_BYTES;
                        output[HEADER..HEADER + POLL_REPLY_BYTES].copy_from_slice(
                            if self.cancelled {
                                &CANCEL_REPLY
                            } else if waiting {
                                &UP_REPLY
                            } else {
                                &PROCESSING_REPLY
                            },
                        );
                    }
                }
                _ => {}
            }
        }
        let status = if slot != 0x00 {
            ICC_ABSENT
        } else {
            u8::from(self.ended)
        } | if error != 0x00 { COMMAND_FAILED } else { 0x00 };
        response(
            (&mut output[..HEADER]).try_into().unwrap(),
            kind,
            u32::try_from(reply_bytes).unwrap(),
            slot,
            header[SEQUENCE_OFFSET],
            status,
            if error == 0x00 {
                P::SUCCESS_ERROR
            } else {
                error
            },
            0x00,
        );
        self.frame = Frame::new();
        self.draining = false;
        self.prefix.fill(0x00);
        Some(HEADER + reply_bytes)
    }
}
