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
    cancelled: usize,
    submissions: usize,
    snapshot: Report,
}
impl Fake {
    fn complete(&mut self) {
        assert!(self.busy);
        // REPORT must stay unchanged for the entire controller-owned lease.
        // SAFETY: The transport fixture serializes this call and owns the fake controller state.
        let report = unsafe { &*core::ptr::addr_of!(REPORT) };
        assert_eq!(report, &self.snapshot);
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
    fn cancel(&mut self, _: bool) {
        self.cancelled += 1;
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
    unsafe fn send(&mut self, report: *const Report, epoch: u32) -> bool {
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
        // SAFETY: The caller supplies the live fixed-size keyboard report.
        self.snapshot = unsafe { *report };
        self.busy = true;
        self.submissions += 1;
        true
    }
}

// One serialized scenario owns the production singleton, matching firmware.
#[test]
fn keyboard_controller_leases_retries_preemption_and_reset() {
    let _guard = crate::TRANSPORT_TEST_LOCK.lock().unwrap();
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
        cancelled: 0,
        submissions: 0,
        snapshot: [0; KEYBOARD_PACKET_BYTES],
    };
    // SAFETY: The transport fixture serializes this call and owns the fake controller state.
    unsafe {
        KEYBOARD = Keyboard::new();
        REPORT = [0; KEYBOARD_PACKET_BYTES];
        EPOCH = 0;
        PENDING = false;
        RESET_OUTPUT = false;
        poll(&mut io);
        assert_eq!((io.samples, io.consumed, io.cancelled), (0, 0, 0));
        io.hid_busy = false;
        io.fail = true;
        poll(&mut io);
        assert_eq!((io.consumed, io.submissions, io.cancelled), (1, 0, 1));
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
        io.web_busy = true;
        let before = io.samples;
        io.fail = true;
        poll(&mut io);
        assert_eq!((io.consumed, io.submissions, io.samples), (1, 1, before));
        poll(&mut io);
        assert_eq!((io.consumed, io.submissions, io.samples), (1, 2, before));
        assert_eq!(io.snapshot, [0; 8]);
        io.web_busy = false;
        poll(&mut io);
        assert_eq!(io.consumed, 1);
        io.complete();
        poll(&mut io);
        assert_eq!((io.consumed, io.submissions), (2, 3));
        io.complete();
        poll(&mut io);
        io.complete();
        io.reset_on_send = true;
        poll(&mut io);
        assert_eq!((io.consumed, io.submissions), (3, 4));
        poll(&mut io);
        assert_eq!((io.submissions, io.cancelled), (4, 2));
        io.available = 4;
        io.fail = true;
        poll(&mut io);
        assert_eq!((io.consumed, io.submissions), (4, 4));
        poll(&mut io);
        assert_eq!((io.consumed, io.submissions), (4, 5));
        assert_eq!(io.snapshot, [0, 0, 0, 0, 0, 0, 0, 1]);
        io.complete();
        io.web_busy = true;
        poll(&mut io);
        assert_eq!(io.submissions, 6);
        assert_eq!(io.snapshot, [0; 8]);
        io.complete();
        io.web_busy = false;
        io.epoch += 1;
        poll(&mut io);
        assert_eq!((io.submissions, io.cancelled), (6, 3));
        io.contactless = true;
        let before = io.samples;
        poll(&mut io);
        assert_eq!(io.samples, before);
        io.contactless = false;
        io.configured = false;
        poll(&mut io);
        assert_eq!(io.samples, before);
    }
}
