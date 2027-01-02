// SPDX-License-Identifier: Apache-2.0
#![cfg(feature = "ctap")]
use canokey_core::runtime::{
    ctaphid::{Scratch, Transport},
    engine::HidLease,
};
use canokey_protocol::ctaphid::{self as wire, Error};
mod support;

type Memory = ProfileMemory<canokey_core::config::CanoKeyLimits>;

#[derive(Default)]
struct ProfileMemory<L> {
    limits: core::marker::PhantomData<L>,
    staging_bytes: Option<usize>,
    disabled: bool,
    bytes: Vec<u8>,
    closes: usize,
    inline_closes: usize,
    reads: Vec<(usize, usize)>,
    leased: bool,
    busy: bool,
    fail: bool,
    fail_read: bool,
    response_length: Option<usize>,
    response_failure: bool,
    response_closes: usize,
    core: canokey_core::Core,
}
impl<L: canokey_platform_api::RequestLimits> Scratch for ProfileMemory<L> {
    type Limits = L;
    fn capacity(&self) -> usize {
        self.staging_bytes.unwrap_or(wire::MAX_MESSAGE)
    }
    fn webauthn_enabled(&mut self) -> bool {
        !self.disabled
    }
    fn begin(&mut self, pke: bool, _preserve_context: bool) -> Result<(), Error> {
        assert!(!self.leased);
        if self.busy {
            return Err(Error::Busy);
        }
        self.leased = true;
        if pke {
            self.bytes.resize(self.capacity(), 0);
        }
        Ok(())
    }
    fn write(&mut self, offset: usize, bytes: &[u8]) -> Result<(), Error> {
        assert!(self.leased);
        if self.fail {
            return Err(Error::Other);
        }
        self.bytes[offset..offset + bytes.len()].copy_from_slice(bytes);
        Ok(())
    }
    fn read(&mut self, offset: usize, bytes: &mut [u8]) -> Result<(), Error> {
        assert!(self.leased);
        if self.fail {
            return Err(Error::Other);
        }
        if self.fail_read {
            return Err(Error::Other);
        }
        self.reads.push((offset, bytes.len()));
        bytes.copy_from_slice(&self.bytes[offset..offset + bytes.len()]);
        Ok(())
    }
    fn begin_request(&mut self) -> Result<HidLease, Error> {
        support::with_platform(&mut support::Backend::default(), |p| {
            self.core.begin_ctap(p).ok_or(Error::Busy)
        })
    }
    fn consume_request(&mut self, lease: &HidLease, bytes: &[u8]) -> Result<(), Error> {
        self.core
            .consume_hid_request(lease, bytes)
            .map_err(|_| Error::Other)
    }
    fn finish_request(&mut self, lease: &HidLease, _cid: u32) -> Result<usize, Error> {
        assert!(!self.leased, "execution requires staging release");
        if let Some(length) = self.response_length {
            return Ok(length);
        }
        support::with_platform(&mut support::Backend::default(), |p| {
            self.core
                .finish_hid_request(lease, p)
                .map_err(|_| Error::Other)
        })
    }
    fn wink(&mut self, _cid: u32) {}
    fn read_response(
        &mut self,
        lease: &HidLease,
        offset: usize,
        out: &mut [u8],
    ) -> Result<(), Error> {
        if self.response_failure {
            return Err(Error::Other);
        }
        if self.response_length.is_some() {
            for (i, byte) in out.iter_mut().enumerate() {
                *byte = ((offset + i) * 13) as u8;
            }
            return Ok(());
        }
        support::with_platform(&mut support::Backend::default(), |p| {
            self.core
                .read_ctap(lease, offset, out, p)
                .map_err(|_| Error::Other)
        })
    }
    fn close_response(&mut self, lease: HidLease) {
        self.response_closes += 1;
        support::with_platform(&mut support::Backend::default(), |p| {
            self.core.close_ctap(lease, p)
        });
    }
    fn close_inline(&mut self) {
        self.inline_closes += 1;
        self.close();
    }
    fn close(&mut self) {
        assert!(self.leased, "source must close exactly once");
        self.leased = false;
        self.closes += 1;
        self.bytes.fill(0);
    }
}
// Build input independently of the production encoder.
fn initial(cid: u32, cmd: u8, length: usize, payload: &[u8]) -> [u8; 64] {
    let mut frame = [0; 64];
    frame[..4].copy_from_slice(&cid.to_be_bytes());
    frame[4] = cmd;
    frame[5] = (length >> 8) as u8;
    frame[6] = length as u8;
    frame[7..7 + payload.len()].copy_from_slice(payload);
    frame
}
fn continuation(cid: u32, seq: u8, data: &[u8]) -> [u8; 64] {
    let mut frame = [0; 64];
    frame[..4].copy_from_slice(&cid.to_be_bytes());
    frame[4] = seq;
    frame[5..5 + data.len()].copy_from_slice(data);
    frame
}
fn request(hid: &mut Transport, memory: &mut impl Scratch, command: u8, body: &[u8]) {
    let mut out = [0; 64];
    let first = body.len().min(57);
    assert!(!hid.receive(
        &initial(0x12345678, command, body.len(), &body[..first]),
        0,
        &mut out,
        memory
    ));
    for (seq, part) in body[first..].chunks(59).enumerate() {
        assert!(!hid.receive(
            &continuation(0x12345678, seq as u8, part),
            seq as u32 + 1,
            &mut out,
            memory
        ));
    }
}

#[test]
fn ping_boundaries_and_monotonic_source_lifetime() {
    for length in [0, 57, 58, 192, 193, 1024, 1033, 1288, 1296] {
        let mut hid = Transport::new();
        let mut memory = Memory::default();
        let body: Vec<u8> = (0..length).map(|n| (n * 37) as u8).collect();
        request(&mut hid, &mut memory, wire::PING, &body);
        let mut result = Vec::new();
        let mut out = [0; 64];
        let mut reports = 0;
        while hid.transmit(&mut out, &mut memory) {
            assert_eq!(&out[..4], &[0x12, 0x34, 0x56, 0x78]);
            let start = if reports == 0 {
                assert_eq!(&out[4..7], &[0x81, (length >> 8) as u8, length as u8]);
                7
            } else {
                assert_eq!(out[4], reports - 1);
                5
            };
            result.extend_from_slice(&out[start..start + (length - result.len()).min(64 - start)]);
            reports += 1;
        }
        assert_eq!(result, body);
        assert!(hid.active());
        assert_eq!(memory.closes, 0); // final report still in flight
        hid.completed(&mut memory);
        hid.completed(&mut memory);
        assert!(!hid.active());
        assert_eq!(memory.closes, 1);
        assert_eq!(memory.inline_closes, usize::from(length <= 192));
        if length > 192 {
            let mut offset = 0;
            for (at, n) in memory.reads {
                assert_eq!(at, offset);
                offset += n;
            }
            assert_eq!(offset, length);
        } else {
            assert!(memory.reads.is_empty());
        }
    }
}

#[test]
fn channel_contention_resync_sequence_and_wrapping_timeout() {
    let mut hid = Transport::new();
    let mut mem = Memory::default();
    let mut out = [0; 64];
    let start = initial(0x12345678, wire::PING, 193, &[1; 57]);
    assert!(!hid.receive(&start, u32::MAX - 99, &mut out, &mut mem));
    assert!(hid.receive(&initial(2, wire::PING, 0, &[]), 0, &mut out, &mut mem));
    assert_eq!(&out[..8], &[0, 0, 0, 2, 0xbf, 0, 1, 6]);
    assert_eq!(mem.closes, 0);
    assert!(!hid.timeout(699, &mut out, &mut mem));
    assert!(!hid.timeout(700, &mut out, &mut mem));
    assert!(hid.timeout(701, &mut out, &mut mem));
    assert_eq!(out[7], 5);
    assert_eq!(mem.closes, 1);
    assert!(!hid.receive(&start, 0, &mut out, &mut mem));
    assert!(hid.receive(
        &continuation(0x12345678, 1, &[0; 59]),
        1,
        &mut out,
        &mut mem
    ));
    assert_eq!(out[7], 4);
    assert!(!hid.receive(&start, 2, &mut out, &mut mem));
    let nonce = [1, 2, 3, 4, 5, 6, 7, 8];
    assert!(hid.receive(
        &initial(0x12345678, wire::INIT, 8, &nonce),
        3,
        &mut out,
        &mut mem
    ));
    assert_eq!(
        &out[7..24],
        &[
            1, 2, 3, 4, 5, 6, 7, 8, 0x12, 0x34, 0x56, 0x78, 2, 0, 0, 0, 0x0d
        ]
    );
    assert_eq!(mem.closes, 3);
    hid.reset(&mut mem);
    assert_eq!(mem.closes, 3);
}

#[test]
fn failures_release_only_owned_storage() {
    let mut hid = Transport::new();
    let mut mem = Memory {
        busy: true,
        ..Memory::default()
    };
    let mut out = [0; 64];
    let start = initial(1, wire::PING, 193, &[1; 57]);
    assert!(hid.receive(&start, 0, &mut out, &mut mem));
    assert_eq!(out[7], 6);
    assert_eq!(mem.closes, 0);
    mem.busy = false;
    mem.fail = true;
    assert!(hid.receive(&start, 0, &mut out, &mut mem));
    assert_eq!(out[7], 0x7f);
    assert_eq!(mem.closes, 1);
    mem.fail = false;
    request(&mut hid, &mut mem, wire::PING, &[0; 193]);
    mem.fail = true;
    assert!(hid.transmit(&mut out, &mut mem));
    assert_eq!(out[7], 0x7f);
    assert_eq!(mem.closes, 2);
    hid.reset(&mut mem);
    assert_eq!(mem.closes, 2);
}

#[test]
fn cbor_releases_input_before_response_and_cancel_is_silent() {
    let mut hid = Transport::new();
    let mut mem = Memory::default();
    let mut out = [0; 64];
    assert!(!hid.receive(&initial(1, wire::CANCEL, 0, &[]), 0, &mut out, &mut mem));
    request(&mut hid, &mut mem, wire::CBOR, &[0x04]);
    assert_eq!(mem.closes, 1);
    assert!(hid.transmit(&mut out, &mut mem));
    assert_eq!(
        &out[9..20],
        &[
            1, 0x83, 0x68, b'F', b'I', b'D', b'O', b'_', b'2', b'_', b'0'
        ]
    );
    hid.completed(&mut mem);
    assert_eq!(mem.closes, 1);
    while hid.transmit(&mut out, &mut mem) {
        hid.completed(&mut mem);
    }
    request(&mut hid, &mut mem, wire::CBOR, &[0x7f; 193]);
    assert_eq!(mem.closes, 2);
    assert_eq!(mem.reads, [(0, 192), (192, 1)]);
    assert!(!mem.leased);
    assert!(hid.transmit(&mut out, &mut mem));
    assert_eq!(&out[4..8], &[0x90, 0, 1, 0xf1]);
    hid.completed(&mut mem);
    let mut query = vec![6, 0xa2, 2, 1, 0x18, 99, 0x58, 200];
    query.extend_from_slice(&[0x37; 200]);
    request(&mut hid, &mut mem, wire::CBOR, &query);
    assert_eq!(mem.closes, 3);
    assert!(!mem.leased);
    assert!(hid.transmit(&mut out, &mut mem));
    assert_eq!(&out[4..11], &[0x90, 0, 4, 0, 0xa1, 3, 8]);
    hid.completed(&mut mem);
    // A crypto command with a large ignored extension must also close PKE
    // before execution. The scratch adapter checks that boundary.
    let mut agreement = vec![6, 0xa3, 1, 1, 2, 2, 0x18, 99, 0x59, 2, 0xbc];
    agreement.extend_from_slice(&[0; 700]);
    request(&mut hid, &mut mem, wire::CBOR, &agreement);
    assert_eq!(mem.closes, 4);
    assert!(hid.transmit(&mut out, &mut mem));
    assert_eq!(&out[7..11], &[0, 0xa1, 1, 0xa5]);
    hid.completed(&mut mem);
    assert!(hid.transmit(&mut out, &mut mem));
    hid.completed(&mut mem);
    assert!(!hid.active());
}

#[test]
fn cancel_during_unknown_value_rx_is_sequence_error_before_parser_entry() {
    const CID: u32 = 0x12345678;
    // getPinRetries plus four ignored arrays around a 256-byte string.
    // This spans PKE-backed RX and the parser's 192-byte read boundary.
    let mut body = vec![6, 0xa2, 2, 1, 0x18, 99, 0x81, 0x81, 0x81, 0x81, 0x59, 1, 0];
    body.extend_from_slice(&[0x42; 256]);
    let mut hid = Transport::new();
    let mut memory = Memory::default();
    let mut out = [0; wire::REPORT_SIZE];
    assert!(!hid.receive(
        &initial(CID, wire::CBOR, body.len(), &body[..57]),
        0,
        &mut out,
        &mut memory
    ));
    assert!(hid.receive(
        &initial(CID, wire::CANCEL, 0, &[]),
        1,
        &mut out,
        &mut memory
    ));
    assert_eq!(&out[4..8], &[wire::ERROR, 0, 1, Error::Sequence as u8]);
    assert!(memory.core.can_preempt());
    for (seq, bytes) in body[57..].chunks(59).enumerate() {
        // The abandoned request never feeds the CBOR parser. Its remaining
        // continuations are spurious; a complete new request must recover.
        assert!(!hid.receive(
            &continuation(CID, seq as u8, bytes),
            seq as u32 + 2,
            &mut out,
            &mut memory
        ));
    }
    assert_eq!(memory.closes, 1);
    assert!(!memory.leased);
    assert!(!hid.transmit(&mut out, &mut memory));
    request(&mut hid, &mut memory, wire::CBOR, &body);
    assert!(hid.transmit(&mut out, &mut memory));
    assert_eq!(&out[4..11], &[0x90, 0, 4, 0, 0xa1, 3, 8]);
    hid.completed(&mut memory);
    assert!(!hid.active());

    assert!(!hid.receive(
        &initial(CID, wire::CBOR, body.len(), &body[..57]),
        0,
        &mut out,
        &mut memory
    ));
    hid.reset(&mut memory);
    assert!(!memory.leased);
    request(&mut hid, &mut memory, wire::CBOR, &[4]);
    assert!(hid.transmit(&mut out, &mut memory));
    assert_eq!(out[7], 0);
}

#[test]
fn apdu_input_abort_preserves_response_backing() {
    use canokey_core::runtime::{engine::Dispatch, registry::Registry};
    use canokey_protocol::apdu::Header;
    let mut ctap = Registry::new();
    support::with_platform(&mut support::Backend::default(), |p| {
        ctap.select(
            &canokey_protocol::apdu::FIDO_USB_AID,
            canokey_protocol::apdu::Transport::Usb,
            p,
        )
        .unwrap();
        let h = Header {
            cla: 0x80,
            ins: 0x10,
            p1: 0,
            p2: 0,
        };
        ctap.begin_command(h, p).unwrap();
        ctap.consume(&[0x04], p).unwrap();
        assert!(ctap.finish(h, 256, p).unwrap().0 > 0);
        assert!(ctap.consume(&[0x04], p).is_err());
        ctap.abort_command(p);
        let mut prefix = [0; 8];
        ctap.read_response(2, &mut prefix, p).unwrap();
        assert_eq!(prefix, [1, 0x83, 0x68, b'F', b'I', b'D', b'O', b'_']);
        ctap.close_response(p);
        assert!(ctap.read_response(0, &mut prefix, p).is_err());
    });
}

#[test]
fn unsupported_commands_are_rejected_without_acquiring_request_storage() {
    const LOCK: u8 = wire::CMD_INIT_BIT | 0x04; // CTAP 2.3 §11.2.9.2.2.
    let mut hid = Transport::new();
    let mut memory = Memory::default();
    let mut out = [0; 64];
    for (command, length, payload) in [
        (wire::MSG, 7, &[0; 7][..]),
        (wire::MSG, 256, &[0; 7][..]),
        (LOCK, 1, &[3][..]),
    ] {
        assert!(hid.receive(
            &initial(1, command, length, payload),
            0,
            &mut out,
            &mut memory
        ));
        assert_eq!(&out[4..8], &[wire::ERROR, 0, 1, Error::Command as u8]);
        assert!(!memory.leased);
        assert_eq!(memory.closes, 0);
    }
}

#[test]
fn wink_led_deadline_survives_clock_wrap() {
    for start in [0, u32::MAX - 10, u32::MAX] {
        let wink = canokey_platform_api::Wink::new();
        assert_eq!(wink.sample(start), None);
        wink.start(start);
        assert_eq!(wink.sample(start), Some(true));
        assert_eq!(wink.sample(start.wrapping_add(50)), Some(false));
        assert!(wink.active());
        assert_eq!(wink.sample(start.wrapping_add(100)), Some(true));
        assert_eq!(wink.sample(start.wrapping_add(1_000)), Some(false));
        assert!(!wink.active());
        assert_eq!(wink.sample(start.wrapping_add(1_001)), None);
        wink.start(start);
        let next = start.wrapping_add(1_000);
        wink.start(next);
        assert_eq!(wink.sample(next), Some(true));
        wink.clear();
        assert_eq!(wink.sample(start), None);
    }
}

#[test]
fn parser_workspace_is_released_after_staged_read_failure() {
    let mut hid = Transport::new();
    let mut mem = Memory {
        fail_read: true,
        ..Memory::default()
    };
    let mut out = [0; 64];
    assert!(!hid.receive(
        &initial(1, wire::CBOR, 193, &[0; 57]),
        0,
        &mut out,
        &mut mem
    ));
    assert!(!hid.receive(&continuation(1, 0, &[0; 59]), 1, &mut out, &mut mem));
    assert!(!hid.receive(&continuation(1, 1, &[0; 59]), 2, &mut out, &mut mem));
    assert!(hid.receive(&continuation(1, 2, &[0; 18]), 3, &mut out, &mut mem));
    assert_eq!(out[7], 0x7f);
    assert!(!hid.active());
    assert!(!mem.leased);
    assert_eq!(mem.closes, 1);
    // A failed staging read never commits the native owner. A fresh
    // request can acquire the same Core and complete normally.
    assert_eq!(mem.core.owner(), None);
    support::with_platform(&mut support::Backend::default(), |p| {
        assert_eq!(support::execute(&mut mem.core, &[&[0x04]], p)[0], 0);
    });
}

#[test]
fn disabled_webauthn_rejects_cbor_and_msg_without_disabling_ping() {
    let mut hid = Transport::new();
    let mut memory = Memory {
        disabled: true,
        ..Memory::default()
    };
    let mut out = [0; 64];
    for command in [wire::CBOR, wire::MSG] {
        assert!(hid.receive(
            &initial(0x12345678, command, 1, &[4]),
            0,
            &mut out,
            &mut memory
        ));
        assert_eq!(&out[4..8], &[wire::ERROR, 0, 1, Error::Command as u8]);
        assert!(memory.core.can_preempt());
        assert!(!memory.leased);
    }
    request(&mut hid, &mut memory, wire::PING, &[1, 2, 3]);
    assert!(hid.transmit(&mut out, &mut memory));
    assert_eq!(&out[4..10], &[wire::PING, 0, 3, 1, 2, 3]);
}

#[test]
fn response_limits_and_read_failure_close_once() {
    let command = wire::CBOR;
    let body = &[0x04];
    for length in [
        0,
        1,
        57,
        58,
        wire::MAX_MESSAGE,
        wire::MAX_MESSAGE + 1,
        65536,
        usize::MAX,
    ] {
        for read_failure in [false, true] {
            if read_failure && (length == 0 || length > wire::MAX_MESSAGE) {
                continue;
            }
            let mut hid = Transport::new();
            let mut memory = Memory {
                response_length: Some(length),
                response_failure: read_failure,
                ..Memory::default()
            };
            let mut out = [0; 64];
            let rejected = hid.receive(
                &initial(1, command, body.len(), body),
                0,
                &mut out,
                &mut memory,
            );
            if length > wire::MAX_MESSAGE {
                assert!(rejected);
                assert_eq!(&out[4..8], &[wire::ERROR, 0, 1, Error::Length as u8]);
            } else {
                assert!(!rejected);
                let mut offset = 0;
                let mut frame = 0;
                while hid.transmit(&mut out, &mut memory) {
                    if read_failure {
                        assert_eq!(&out[4..8], &[wire::ERROR, 0, 1, Error::Other as u8]);
                        break;
                    }
                    let start = if frame == 0 { 7 } else { 5 };
                    assert_eq!(
                        out[4],
                        if frame == 0 {
                            command
                        } else {
                            (frame - 1) as u8
                        }
                    );
                    if frame == 0 {
                        assert_eq!(u16::from_be_bytes([out[5], out[6]]) as usize, length);
                    }
                    let count = (length - offset).min(64 - start);
                    for i in 0..count {
                        assert_eq!(out[start + i], ((offset + i) * 13) as u8);
                    }
                    assert_eq!(memory.response_closes, 0);
                    offset += count;
                    frame += 1;
                    assert!(frame <= 129);
                    hid.completed(&mut memory);
                }
                if !read_failure {
                    assert_eq!(offset, length);
                }
            }
            assert!(!hid.active());
            assert_eq!(memory.closes, 1);
            assert_eq!(memory.response_closes, 1);
            hid.reset(&mut memory);
            hid.completed(&mut memory);
            assert!(!hid.transmit(&mut out, &mut memory));
            assert_eq!(memory.response_closes, 1);
        }
    }
}

#[test]
fn total_message_limit_applies_before_staging_for_all_commands() {
    let mut hid = Transport::new();
    let mut mem = Memory::default();
    let mut out = [0; 64];
    for (command, length) in [
        (wire::PING, canokey_core::config::CTAP_MAX_REQUEST + 1),
        (wire::CBOR, canokey_core::config::CTAP_MAX_REQUEST + 1),
    ] {
        assert!(hid.receive(&initial(1, command, length, &[]), 0, &mut out, &mut mem));
        assert_eq!(&out[4..8], &[wire::ERROR, 0, 1, Error::Length as u8]);
        assert!(!hid.active() && !mem.leased);
    }
}

#[derive(Default)]
struct LargeRequests;
impl canokey_platform_api::RequestLimits for LargeRequests {
    const CTAP_REQUEST_MAX_BYTES: usize = 2048;
}

#[test]
fn admission_checks_both_product_limit_and_staging_capacity() {
    use canokey_platform_api::{CIU_PKE_STAGING_BYTES, RequestLimits};

    for (staging_bytes, limit) in [
        (None, LargeRequests::CTAP_REQUEST_MAX_BYTES),
        (Some(CIU_PKE_STAGING_BYTES), CIU_PKE_STAGING_BYTES),
    ] {
        for length in [limit - 1, limit, limit + 1] {
            let mut hid = Transport::new();
            let mut memory = ProfileMemory::<LargeRequests> {
                staging_bytes,
                ..Default::default()
            };
            let mut out = [0; 64];
            let rejected = hid.receive(
                &initial(1, wire::CBOR, length, &[0xa5; 57]),
                0,
                &mut out,
                &mut memory,
            );
            assert_eq!(rejected, length > limit);
            assert_eq!(memory.leased, length <= limit);
            if rejected {
                assert_eq!(out[7], Error::Length as u8);
            }
            hid.reset(&mut memory);
        }
    }
    for length in [2047, 2048] {
        let mut hid = Transport::new();
        let mut memory = ProfileMemory::<LargeRequests>::default();
        let body = vec![0xa5; length];
        request(&mut hid, &mut memory, wire::PING, &body);
        let mut out = [0; 64];
        let mut received = Vec::new();
        while hid.transmit(&mut out, &mut memory) {
            let report = wire::Report::decode(&out);
            let count = report.data.len().min(length - received.len());
            received.extend_from_slice(&report.data[..count]);
        }
        assert_eq!(received, body);
        hid.completed(&mut memory);
        assert!(!memory.leased);
    }
}
