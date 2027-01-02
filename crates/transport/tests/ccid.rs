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
            assert_eq!(usize::from(out[8]), index);
            assert!(!poll.ended);
        }
    }
}

#[test]
fn invalid_transfer_cannot_cancel_a_presence_wait() {
    let mut poll = Polling::<ShortApdu>::new();
    let mut out = [0; HEADER + 3];
    let mut header = [0; HEADER];
    header[0] = TRANSFER;
    header[1] = 4;
    for index in SPECIFIC_OFFSET..HEADER {
        header[index] = 1;
        assert_eq!(poll.feed(&header, 0, true, &mut out), None);
        assert_eq!(
            poll.feed(&[0x80, 0x11, 0x11, 0x00], 0, true, &mut out),
            Some(HEADER)
        );
        assert_eq!((out[7], usize::from(out[8])), (COMMAND_FAILED, index));
        assert!(!poll.cancelled);
        header[index] = 0;
    }
    assert_eq!(poll.feed(&header, 2, true, &mut out), None);
    assert_eq!(
        poll.feed(&[0x80, 0x11, 0x00, 0x00], 3, true, &mut out),
        Some(HEADER + 3)
    );
    assert_eq!(out[HEADER..], [0x02, 0x91, 0x00]);
}

#[test]
fn progress_can_only_reply_to_idle_slot_polls() {
    use canokey_transport::ccid::{Backend, Transport};
    struct Reader;
    impl Backend for Reader {
        fn reset(&mut self) {
            panic!("unexpected reset")
        }
        fn exchange(&mut self, _: &[u8], _: &mut [u8]) -> Result<usize, ()> {
            panic!("unexpected APDU")
        }
        fn slot_power(&mut self) -> bool {
            true
        }
        fn reply_time(&self) -> u32 {
            17
        }
    }
    let mut normal = Transport::<ShortApdu>::new();
    let mut progress = Transport::<ShortApdu>::new();
    let mut expected = [0; HEADER + 64];
    let mut actual = [0; HEADER];
    let mut header = [0; HEADER];
    for command in [TRANSFER, POWER_ON, POWER_OFF, GET_PARAMETERS] {
        header[0] = command;
        assert!(!progress.queue_slot_status(&header, 17, &mut actual));
    }
    header[0] = SLOT_STATUS;
    header[1] = 1;
    assert!(!progress.queue_slot_status(&header, 17, &mut actual));
    header[1] = 0;
    assert!(!progress.queue_slot_status(&header, 17, &mut actual[..HEADER - 1]));
    for (index, value) in [
        (SEQUENCE_OFFSET, 42),
        (SLOT_OFFSET, 1),
        (SPECIFIC_OFFSET, 2),
    ] {
        header[index] = value;
        normal.receive(&header);
        normal.execute(true, &mut Reader, &mut expected);
        assert!(progress.queue_slot_status(&header, 17, &mut actual));
        assert!(progress.presence_reply());
        assert_eq!(normal.reply(&expected), progress.reply(&actual));
        assert!(!progress.reply_expired(26, 10));
        assert!(progress.reply_expired(27, 10));
        assert!(!progress.queue_slot_status(&header, 20, &mut actual));
        normal.submitted();
        progress.submitted();
        assert!(!progress.queue_slot_status(&header, 20, &mut actual));
        normal.completed();
        progress.completed();
        header[index] = 0;
    }
    // The restricted path must also reflect an already powered slot.
    header[0] = POWER_ON;
    for transport in [&mut normal, &mut progress] {
        transport.receive(&header);
        transport.execute(false, &mut Reader, &mut expected);
        transport.submitted();
        transport.completed();
    }
    header[0] = SLOT_STATUS;
    normal.receive(&header);
    normal.execute(true, &mut Reader, &mut expected);
    assert!(progress.queue_slot_status(&header, 17, &mut actual));
    assert_eq!(normal.reply(&expected), progress.reply(&actual));
    progress.submitted();
    progress.completed();
    progress.receive(&header[..1]);
    assert!(!progress.queue_slot_status(&header, 17, &mut actual));
}
