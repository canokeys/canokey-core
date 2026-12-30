// SPDX-License-Identifier: Apache-2.0
//! Main-loop presence operation; no C callback may reenter the core.
#[cfg(feature = "ctap")]
pub use canokey_ctap::presence::Error;
#[cfg(presence_applet)]
pub use canokey_ctap::presence::Request;

/// Factory-reset presence on products without touch: the one-time UP of the
/// current NFC power-on. The holder presents the card again for the reset,
/// within the CTAP NFC UP lifetime and before any other operation consumes it.
#[cfg(all(feature = "admin", not(feature = "touch")))]
pub fn strong(device: &mut (impl crate::platform_api::Device + ?Sized)) -> bool {
    device.contactless() && device.progress() && device.take_nfc_up()
}

/// Five fresh short touches, each prompted within a two-second blink window.
/// Delay after each release separates prompts; only raw transport progress runs.
#[cfg(all(feature = "admin", feature = "touch"))]
pub fn strong(device: &mut (impl crate::platform_api::Device + ?Sized)) -> bool {
    const LONG_TOUCH_MS: u32 = 500;
    const SHORT_TOUCH_WINDOW_MS: u32 = 2_000;
    const STRONG_TOUCH_COUNT: u32 = 5;
    const STRONG_RELEASE_GAP_MS: u32 = SHORT_TOUCH_WINDOW_MS;
    const BLINK_FAST_MS: u32 = 50;
    const BLINK_SLOW_MS: u32 = 200;

    // Touch products require physical gestures and forbid reset over NFC.
    if device.contactless() {
        return false;
    }
    // This deliberately remains separate from `wait`: factory reset requires
    // five released, short gestures with alternating 50/200 ms LED prompts
    // and two-second gaps; ordinary authorization uses one gesture with
    // continuous 100 ms LED blinking.
    let accepted = (|| {
        for round in 0..STRONG_TOUCH_COUNT {
            let start = device.now();
            let mut armed = !device.touched();
            let mut pressed = None;
            loop {
                let elapsed = device.now().wrapping_sub(start);
                if elapsed >= SHORT_TOUCH_WINDOW_MS || !device.progress() {
                    return false;
                }
                let blink = if round % 2 == 0 {
                    BLINK_FAST_MS
                } else {
                    BLINK_SLOW_MS
                };
                device.led((elapsed / blink).is_multiple_of(2));
                let touch = device.touched();
                if !armed {
                    armed = !touch;
                    continue;
                }
                if touch && pressed.is_none() {
                    pressed = Some(device.now());
                }
                if !touch && let Some(since) = pressed {
                    if device.now().wrapping_sub(since) >= LONG_TOUCH_MS {
                        return false;
                    }
                    break;
                }
            }
            device.led(false);
            let released = device.now();
            while device.now().wrapping_sub(released) < STRONG_RELEASE_GAP_MS {
                if !device.progress() {
                    return false;
                }
            }
        }
        true
    })();
    device.led_idle();
    accepted
}

#[cfg(all(
    test,
    feature = "pass",
    any(feature = "oath", feature = "openpgp", feature = "piv")
))]
mod tests {
    use super::*;
    use crate::platform_api::Device;
    use canokey_ctap::presence::Error;
    struct Held {
        ticks: u32,
        connected: bool,
    }
    impl Device for Held {
        fn serial(&mut self, out: &mut [u8; 4]) {
            out.fill(0);
        }
        fn now(&mut self) -> u32 {
            self.ticks
        }
        fn touched(&mut self) -> bool {
            true
        }
        fn progress(&mut self) -> bool {
            self.ticks += 1000;
            self.connected
        }
        fn led(&mut self, _: bool) {}
    }
    #[test]
    fn ordinary_prompt_restores_idle_on_success_timeout_and_cancellation() {
        struct Prompt {
            ticks: u32,
            mode: u8,
            restored: u8,
            samples: u16,
            first: [bool; 6],
            last_tick: u32,
        }
        impl Device for Prompt {
            fn serial(&mut self, _: &mut [u8; 4]) {}
            fn now(&mut self) -> u32 {
                self.ticks
            }
            fn touched(&mut self) -> bool {
                self.mode == 0 && (100..300).contains(&self.ticks)
            }
            fn progress(&mut self) -> bool {
                self.ticks += 100;
                self.mode != 2
            }
            fn led(&mut self, on: bool) {
                if let Some(sample) = self.first.get_mut(self.samples as usize) {
                    *sample = on;
                }
                self.samples += 1;
                self.last_tick = self.ticks;
            }
            fn led_idle(&mut self) {
                self.restored += 1;
            }
        }
        for (mode, expected) in [
            (0, Ok(())),
            (1, Err(Error::Timeout)),
            (2, Err(Error::Cancelled)),
        ] {
            let mut p = Prompt {
                ticks: 0,
                mode,
                restored: 0,
                samples: 0,
                first: [false; 6],
                last_tick: 0,
            };
            assert_eq!(Request::new().wait_result(&mut p), expected);
            assert_eq!(p.restored, 1);
            match mode {
                0 => {
                    assert_eq!(p.samples, 3);
                    assert_eq!(&p.first[..3], &[false, true, false]);
                    assert_eq!(p.last_tick, 300);
                }
                1 => {
                    assert_eq!(p.first, [false, true, false, true, false, true]);
                    assert_eq!(p.samples, 299);
                    assert_eq!(p.last_tick, 29900);
                    assert_eq!(p.ticks, 30000);
                }
                _ => assert_eq!(p.samples, 0),
            }
        }
    }
    #[cfg(all(feature = "admin", feature = "touch"))]
    #[test]
    fn strong_presence_requires_five_released_gestures_and_services_gaps() {
        struct Prompts {
            ticks: u32,
            pulses: u32,
            held: bool,
            cancel_at: u32,
            progress: u32,
            idle: u8,
            on: u32,
            off: u32,
        }
        impl Device for Prompts {
            fn serial(&mut self, _: &mut [u8; 4]) {}
            fn now(&mut self) -> u32 {
                self.ticks
            }
            fn touched(&mut self) -> bool {
                self.held
                    || (self.ticks / 2040 < self.pulses && (20..40).contains(&(self.ticks % 2040)))
            }
            fn progress(&mut self) -> bool {
                self.progress += 1;
                self.ticks += 10;
                self.ticks < self.cancel_at
            }
            fn led(&mut self, on: bool) {
                if on {
                    self.on += 1;
                } else {
                    self.off += 1;
                }
            }
            fn led_idle(&mut self) {
                self.idle += 1;
            }
        }
        for (pulses, held, cancel_at, success) in [
            (5, false, u32::MAX, true),
            (4, false, u32::MAX, false),
            (0, false, u32::MAX, false),
            (5, true, u32::MAX, false),
            (5, false, 1000, false), // Cancellation during the inter-prompt gap.
        ] {
            let mut p = Prompts {
                ticks: 0,
                pulses,
                held,
                cancel_at,
                progress: 0,
                idle: 0,
                on: 0,
                off: 0,
            };
            assert_eq!(strong(&mut p), success);
            assert_eq!(p.idle, 1);
            assert!(p.progress > 0 && p.on > 0);
            if success {
                assert_eq!(p.ticks, 10200);
                assert_eq!(p.progress, 1020);
                assert!(p.off >= 5);
            }
        }
    }

    #[test]
    fn failed_wait_still_claims_gesture() {
        for connected in [true, false] {
            let mut request = Request::new();
            assert!(!request.wait(&mut Held {
                ticks: 0,
                connected
            }));
            assert!(request.take_attempt());
            assert!(!request.take_attempt());
        }
    }
}

#[cfg(all(
    test,
    feature = "ctap",
    feature = "admin",
    not(feature = "static-backend")
))]
mod contactless_tests {
    use super::*;
    struct Contactless {
        live: bool,
        up: bool,
    }
    impl crate::platform_api::Device for Contactless {
        fn serial(&mut self, _: &mut [u8; 4]) {}
        fn now(&mut self) -> u32 {
            panic!("NFC admission must not use the wrapping interval clock")
        }
        fn uptime_ms(&mut self) -> u32 {
            14_999
        }
        fn touched(&mut self) -> bool {
            panic!("no touch hardware in NFC mode")
        }
        fn contactless(&mut self) -> bool {
            true
        }
        fn progress(&mut self) -> bool {
            self.live
        }
        fn take_nfc_up(&mut self) -> bool {
            core::mem::take(&mut self.up)
        }
        fn led(&mut self, _: bool) {
            panic!("no LED prompts in NFC mode")
        }
    }
    #[cfg(any(feature = "piv", feature = "openpgp"))]
    #[test]
    fn nfc_touch_checks_cancellation_without_using_the_cache_or_credential_grant() {
        use crate::mechanisms::touch_cache::wait;
        let mut request = Request::new();
        let mut device = Contactless {
            live: true,
            up: true,
        };
        let mut last = None;
        assert!(wait(&mut last, 15_000, &mut request, &mut device));
        assert!(request.take_attempt() && last.is_none());
        assert_eq!(request.wait_for_credential(&mut device), Ok(()));
        assert!(wait(&mut last, 0, &mut request, &mut device));
        device.live = false;
        last = Some(14_998);
        assert!(!wait(&mut last, 15_000, &mut request, &mut device));
    }
    #[test]
    fn contactless_presence_checks_transport_and_factory_reset_policy() {
        let mut request = Request::new();
        let mut device = Contactless {
            live: true,
            up: true,
        };
        assert_eq!(request.wait_result(&mut device), Ok(()));
        assert_eq!(request.wait_long(&mut device), Err(Error::UpRequired));
        assert_eq!(request.wait_for_credential(&mut device), Ok(()));
        assert_eq!(
            request.wait_for_credential(&mut device),
            Err(Error::UpRequired)
        );
        // Touch products deny reset over NFC without consuming the grant.
        // Contactless-only products consume the power-on grant exactly once.
        device.up = true;
        #[cfg(feature = "touch")]
        assert!(!strong(&mut device) && device.up);
        #[cfg(not(feature = "touch"))]
        assert!(strong(&mut device) && !strong(&mut device));
        device.live = false;
        device.up = true;
        #[cfg(not(feature = "touch"))]
        assert!(!strong(&mut device) && device.up);
        assert_eq!(request.wait_result(&mut device), Err(Error::Cancelled));
    }
}
