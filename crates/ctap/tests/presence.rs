// SPDX-License-Identifier: Apache-2.0
use canokey_ctap::{
    platform_api::Presence,
    presence::{DebouncedRequest, Error, Request, Sample},
};

struct Prompt {
    now: u32,
    step: u32,
    cancel_on_release: bool,
    idle: bool,
    transitions: Vec<(u32, bool)>,
}
impl Presence for Prompt {
    fn now(&mut self) -> u32 {
        self.now
    }
    fn touched(&mut self) -> bool {
        (1..=5_000).contains(&self.step)
    }
    fn contactless(&mut self) -> bool {
        false
    }
    fn progress(&mut self) -> bool {
        self.step += 1;
        self.now = self.now.wrapping_add(1);
        !self.cancel_on_release || self.step != 5_001
    }
    fn led(&mut self, on: bool) {
        self.transitions.push((self.step, on));
        self.idle = false;
    }
    fn led_idle(&mut self) {
        self.idle = true;
    }
}

#[test]
fn cancellation_wins_over_a_qualifying_release_across_clock_wrap() {
    for (cancel_on_release, expected) in [(false, Ok(())), (true, Err(Error::Cancelled))] {
        let mut device = Prompt {
            now: u32::MAX - 2_000,
            step: 0,
            cancel_on_release,
            idle: true,
            transitions: Vec::new(),
        };
        let mut request = Request::new();
        assert_eq!(request.wait_long(&mut device), expected);
        assert_eq!(device.step, 5_001);
        // Poll every millisecond, but only write the initial level and edges.
        assert_eq!(device.transitions.len(), 21);
        assert_eq!(
            &device.transitions[..3],
            &[(1, true), (250, false), (500, true)]
        );
        assert_eq!(device.transitions.last(), Some(&(5_000, true)));
        assert!(device.idle);
        assert!(request.take_attempt());
        assert!(!request.take_attempt());
    }
}

#[test]
fn debounced_press_requires_stable_release_and_an_uninterrupted_hold() {
    use Sample::*;
    let start = u32::MAX - 100;
    let mut request = DebouncedRequest::new(start, 5_000);
    for (elapsed, touched, expected) in [
        (0, true, Waiting),
        (10, false, Waiting),
        (39, true, Waiting), // Release bounced before 30 ms.
        (5_040, true, Waiting),
        (5_041, false, Waiting),
        (5_071, false, Waiting),
        (5_072, true, Waiting),
        (10_071, false, Waiting), // One millisecond short, restart the hold.
        (10_072, true, Waiting),
        (15_071, true, Waiting),
        (15_072, true, Accepted),
        (30_000, false, Accepted),
    ] {
        assert_eq!(
            request.sample(start.wrapping_add(elapsed), touched),
            expected
        );
    }
}

#[test]
fn debounce_is_a_minimum_and_timeout_takes_priority() {
    use Sample::*;
    for (press, expected) in [(31, Accepted), (29_970, TimedOut)] {
        let mut request = DebouncedRequest::new(0, 0);
        assert_eq!(request.sample(0, false), Waiting);
        assert_eq!(request.sample(30, false), Waiting);
        assert_eq!(request.sample(press, true), Waiting);
        assert_eq!(request.sample(press + 29, true), Waiting);
        assert_eq!(request.sample(press + 30, true), expected);
        assert_eq!(request.sample(press + 31, false), expected);
    }
}

#[test]
fn ordinary_prompt_restores_idle_after_timeout() {
    // Start beyond the fixture's touch interval and cross the timer wrap.
    let mut device = Prompt {
        now: u32::MAX - 1_000,
        step: 5_001,
        cancel_on_release: false,
        idle: false,
        transitions: Vec::new(),
    };
    let mut request = Request::new();
    assert_eq!(request.wait_result(&mut device), Err(Error::Timeout));
    assert_eq!(device.step - 5_001, canokey_ctap::presence::TIMEOUT_MS);
    assert!(device.idle);
    assert!(request.take_attempt());
}
