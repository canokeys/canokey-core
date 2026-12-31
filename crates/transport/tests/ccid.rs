// SPDX-License-Identifier: Apache-2.0
use canokey_protocol::ccid::*;
use canokey_transport::ccid::{Polling, RECEIVE_TIMEOUT_MS, ShortApdu};

#[test]
fn polling_timeout_drains_the_known_envelope_once() {
    let mut poll = Polling::<ShortApdu>::new();
    let mut out = [0; HEADER + 3];
    let mut header = [0; HEADER];
    header[0] = TRANSFER;
    header[1] = 4;
    header[SEQUENCE_OFFSET] = 7;
    assert_eq!(poll.feed(&header, 0, false, &mut out), None);
    assert_eq!(
        poll.feed(&[0x80, 0x11], RECEIVE_TIMEOUT_MS, false, &mut out),
        None
    );
    assert_eq!(
        poll.feed(&[0x11, 0], 2 * RECEIVE_TIMEOUT_MS, false, &mut out),
        Some(HEADER)
    );
    assert_eq!((out[SEQUENCE_OFFSET], out[8]), (7, BAD_LENGTH));
    assert!(!poll.receiving() && !poll.cancelled && !poll.ended);
    header[0] = SLOT_STATUS;
    header[1] = 0;
    assert_eq!(
        poll.feed(&header, 2 * RECEIVE_TIMEOUT_MS, false, &mut out),
        Some(HEADER)
    );
    assert_eq!(out[8], SUCCESS_ERROR);
}

#[test]
fn polling_discards_the_packet_that_expires_a_partial_header() {
    let mut poll = Polling::<ShortApdu>::new();
    let mut out = [0; HEADER + 3];
    let mut header = [0; HEADER];
    header[0] = SLOT_STATUS;
    assert_eq!(poll.feed(&header[..1], 0, false, &mut out), None);
    assert_eq!(
        poll.feed(&header[1..], RECEIVE_TIMEOUT_MS, false, &mut out),
        None
    );
    assert!(!poll.receiving());
    assert_eq!(
        poll.feed(&header, RECEIVE_TIMEOUT_MS, false, &mut out),
        Some(HEADER)
    );
    assert_eq!(out[8], SUCCESS_ERROR);
}

#[test]
fn polling_rejects_reserved_control_fields_before_power_changes() {
    for command in [POWER_OFF, SLOT_STATUS] {
        for index in SPECIFIC_OFFSET..HEADER {
            let mut poll = Polling::<ShortApdu>::new();
            let mut header = [0; HEADER];
            header[0] = command;
            header[index] = 1;
            let mut out = [0; HEADER + 3];
            assert_eq!(poll.feed(&header[..index], 0, false, &mut out), None);
            assert_eq!(
                poll.feed(&header[index..], 1, false, &mut out),
                Some(HEADER)
            );
            assert_eq!(out[8], BAD_POWER);
            assert!(!poll.ended);
        }
    }
}
