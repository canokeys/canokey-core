// SPDX-License-Identifier: Apache-2.0
//! Independent usage-table oracle around the real PASS output + keyboard policy.
extern crate std;
use crate::{
    applets::pass::output::Output,
    platform_api::Memory,
    runtime::keyboard::{Report, ascii, press},
};
use std::vec::Vec;
struct Erase;
impl Memory for Erase {
    fn wipe(&self, bytes: &mut [u8]) {
        bytes.fill(0);
    }
}
struct Harness {
    output: Output,
    slots: [Vec<u8>; 2],
    calls: Vec<u8>,
    reports: Vec<Report>,
}
impl Harness {
    fn new(short: &[u8], long: &[u8]) -> Self {
        let mut h = Self {
            output: Output::new(),
            slots: [short.into(), long.into()],
            calls: Vec::new(),
            reports: Vec::new(),
        };
        h.poll(false, 1600, true);
        h
    }
    fn poll(&mut self, pressed: bool, now: u32, idle: bool) {
        let slots = &self.slots;
        let calls = &mut self.calls;
        let ch = self.output.sample(pressed, now, idle, &Erase, |slot, out| {
            calls.push(slot);
            let bytes = &slots[usize::from(slot)];
            out[..bytes.len()].copy_from_slice(bytes);
            bytes.len()
        });
        if !idle {
            assert_eq!(ch, None);
            return;
        }
        let mut report = [0xff; 8];
        if press(ch, &mut report, ascii) {
            self.reports.push(report);
        }
    }
    fn finish(&mut self, now: u32) {
        for tick in now..now + 160 {
            self.poll(false, tick, true);
        }
        assert!(!self.output.busy());
    }
    fn typed(&self) -> Vec<u8> {
        self.reports
            .iter()
            .filter_map(|report| {
                if report[2] == 0 {
                    return None;
                }
                assert_eq!(report[1], 0);
                assert!(report[3..].iter().all(|&b| b == 0));
                let shift = report[0] == 2;
                assert!(shift || report[0] == 0);
                Some(match report[2] {
                    k @ 4..=29 => (if shift { b'A' } else { b'a' }) + k - 4,
                    k @ 30..=38 => {
                        if shift {
                            b"!@#$%^&*("[usize::from(k - 30)]
                        } else {
                            b'1' + k - 30
                        }
                    }
                    39 => {
                        if shift {
                            b')'
                        } else {
                            b'0'
                        }
                    }
                    40 => b'\r',
                    44 => b' ',
                    k @ 45..=56 if k != 50 => {
                        let table = if shift {
                            b"_+{}|?:\"~<>?"
                        } else {
                            b"-=[]\\?;'`,./"
                        };
                        table[usize::from(k - 45)]
                    }
                    other => panic!("invalid US keycode {other}"),
                })
            })
            .collect()
    }
}
#[test]
fn full_charset_and_enter() {
    let charset: Vec<_> = (b' '..=b'~').collect();
    for chunk in charset.chunks(32).chain([b"ok\r".as_slice()]) {
        let mut h = Harness::new(chunk, b"");
        h.poll(true, 2000, true);
        h.poll(false, 2100, true);
        h.finish(2200);
        assert_eq!(h.typed(), chunk);
        assert_eq!(h.reports.len(), chunk.len());
    }
}
#[test]
fn onscreen_toggle_replaces_remaining_text() {
    let mut h = Harness::new(b"xy", b"");
    h.poll(true, 2000, true);
    h.poll(false, 2100, true);
    h.output.eject(&Erase);
    h.finish(2101);
    assert_eq!(h.typed(), b"x");
    assert_eq!(&h.reports[1..], &[[0, 0, 0, 0, 0, 0, 0, 1]]);
}
#[test]
fn touch_routing_empty_slot_and_no_touch() {
    let mut h = Harness::new(b"secret", b"long");
    h.finish(2000);
    assert!(h.calls.is_empty() && h.reports.is_empty());
    h.poll(true, 3000, true);
    h.poll(false, 3600, true);
    h.finish(3601);
    assert_eq!(h.calls, [1]);
    assert_eq!(h.typed(), b"long");
    let mut h = Harness::new(b"", b"");
    h.poll(true, 2000, true);
    h.poll(false, 2100, true);
    h.finish(2101);
    assert_eq!(h.calls, [0]);
    assert!(h.reports.is_empty());
}
#[test]
fn completed_touch_waits_for_text_and_final_key_release() {
    let mut h = Harness::new(b"xy", b"long");
    h.poll(true, 2000, true);
    h.poll(false, 2100, true); // x pressed; controller still owns this report
    h.poll(true, 2200, false);
    h.poll(false, 2300, false); // second gesture completes while first job runs
    assert_eq!(h.calls, [0]);
    assert_eq!(h.typed(), b"x");
    h.poll(false, 2400, true); // x released, queue y and its release together
    h.poll(false, 2402, false); // y still owns the endpoint
    assert_eq!(h.calls, [0]);
    h.finish(2404);
    assert_eq!(h.calls, [0, 0]);
    assert_eq!(h.typed(), b"xyxy");
}
#[test]
fn pending_gesture_is_cleared_by_cancel_and_tracks_long_slot() {
    let mut h = Harness::new(b"xy", b"Z");
    h.poll(true, 2000, true);
    h.poll(false, 2100, true);
    h.poll(true, 2200, false);
    h.poll(false, 2800, false);
    h.finish(2801);
    assert_eq!(h.calls, [0, 1]);
    assert_eq!(h.typed(), b"xyZ");
    let mut h = Harness::new(b"xy", b"Z");
    h.poll(true, 2000, true);
    h.poll(false, 2100, true);
    h.poll(true, 2200, false);
    h.poll(false, 2300, false);
    h.output.inhibit(false, &Erase);
    h.finish(2400);
    assert_eq!(h.calls, [0]);
    assert_eq!(h.typed(), b"x");
}
