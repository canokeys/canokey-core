// SPDX-License-Identifier: Apache-2.0
use super::*;
use canokey_protocol::usb::KEYBOARD_PACKET_BYTES;

struct Fake {
    epoch: u32,
    busy: bool,
    fail: bool,
    reset_on_send: bool,
    hid_busy: bool,
    web_busy: bool,
    configured: bool,
    contactless: bool,
    now: u32,
    consumed: usize,
    available: usize,
    samples: usize,
    submissions: usize,
    snapshot: Report,
}
impl Fake {
    fn complete(&mut self) {
        assert!(self.busy);
        self.busy = false;
    }
}
impl Io for Fake {
    fn contactless(&mut self) -> bool {
        self.contactless
    }
    fn web_busy(&mut self) -> bool {
        self.web_busy
    }
    fn hid_busy(&mut self) -> bool {
        self.hid_busy
    }
    fn epoch(&mut self) -> u32 {
        self.epoch
    }
    fn configured(&mut self) -> bool {
        self.configured
    }
    fn idle(&mut self) -> bool {
        !self.busy
    }
    fn touched(&mut self) -> bool {
        false
    }
    fn now(&mut self) -> u32 {
        self.now += 1;
        self.now
    }
    fn sample(&mut self, _: bool, _: u32, ready: bool) -> Option<u8> {
        self.samples += 1;
        // Two identical keys, a shifted punctuation key, then the onscreen keyboard toggle.
        const TEXT: [u8; 4] = [b'A', b'A', b'~', canokey_protocol::usb::EJECT_SENTINEL];
        if ready && self.consumed < self.available {
            let ch = TEXT[self.consumed];
            self.consumed += 1;
            Some(ch)
        } else {
            None
        }
    }
    fn usage(&mut self, ch: u8) -> Option<(u8, u8)> {
        // A non-US mapping makes an accidental fallback to ASCII observable.
        match ch {
            b'A' => Some((0x40, 0x1d)),
            b'~' => Some((0x02, 0x35)),
            _ => panic!("onscreen toggle must bypass layout lookup"),
        }
    }
    fn send(&mut self, report: &Report, epoch: u32) -> bool {
        assert!(!self.busy);
        if self.reset_on_send {
            self.reset_on_send = false;
            self.epoch += 1;
        }
        if epoch != self.epoch {
            return false;
        }
        if self.fail {
            self.fail = false;
            return false;
        }
        self.snapshot = *report;
        self.busy = true;
        self.submissions += 1;
        true
    }
}

#[test]
fn keyboard_controller_leases_retries_preemption_and_reset() {
    let mut io = Fake {
        epoch: 1,
        busy: false,
        fail: false,
        reset_on_send: false,
        hid_busy: true,
        web_busy: false,
        configured: true,
        contactless: false,
        now: 0,
        consumed: 0,
        available: 3,
        samples: 0,
        submissions: 0,
        snapshot: [0; KEYBOARD_PACKET_BYTES],
    };
    let mut session = Session::new();
    let mut poll = |io: &mut Fake| {
        session.synchronize(io.epoch);
        session.poll(io);
    };
    poll(&mut io);
    assert_eq!(io.samples, 0);
    io.hid_busy = false;
    io.fail = true;
    poll(&mut io);
    assert_eq!((io.consumed, io.submissions), (1, 0));
    io.web_busy = true;
    let before = io.samples;
    poll(&mut io);
    assert_eq!((io.consumed, io.submissions, io.samples), (1, 0, before));
    io.web_busy = false;
    poll(&mut io);
    assert_eq!((io.consumed, io.submissions), (1, 1));
    assert_eq!(io.snapshot, [0x40, 0, 0x1d, 0, 0, 0, 0, 0]);
    let before = io.samples;
    poll(&mut io);
    assert_eq!((io.samples, io.consumed), (before + 1, 1));
    io.complete();
    io.hid_busy = true;
    poll(&mut io);
    assert_eq!((io.consumed, io.submissions), (1, 1));
    io.hid_busy = false;
    poll(&mut io);
    assert_eq!((io.consumed, io.submissions), (2, 2));
    io.complete();
    io.reset_on_send = true;
    poll(&mut io);
    assert_eq!((io.consumed, io.submissions), (3, 2));
    poll(&mut io);
    assert_eq!(io.submissions, 2, "reset must discard the unsent press");
    io.available = 4;
    io.fail = true;
    poll(&mut io);
    assert_eq!((io.consumed, io.submissions), (4, 2));
    poll(&mut io);
    assert_eq!((io.consumed, io.submissions), (4, 3));
    assert_eq!(io.snapshot, [0, 0, 0, 0, 0, 0, 0, 1]);
    io.complete();
    io.contactless = true;
    let before = io.samples;
    poll(&mut io);
    assert_eq!(io.samples, before);
    io.contactless = false;
    io.configured = false;
    poll(&mut io);
    assert_eq!(io.samples, before);
}
