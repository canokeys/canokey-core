// SPDX-License-Identifier: Apache-2.0
//! Bounded boot/loop runner; substitutions never unwind through a C boundary.
use super::*;

use Scenario::*;
#[cfg(feature = "nfc")]
type TestBoot = Boot<crate::callback_provider::CallbackProvider>;
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(dead_code)] // Each transport profile exercises a subset of boot paths.
enum Scenario {
    #[default]
    Normal,
    Nfc,
    FirstBoot,
    MountError,
    InvalidConfig,
    FormatError,
    NfcSetupError,
    NfcDisabled,
    CryptoError,
    NoIndicators,
    SwitchAtStartup,
    SwitchInLoop,
    ShortPulse,
    DisableNfc,
    EnableNfc,
    MarkError,
    ResetBlank,
    ResetTorn,
    ResetNfcDisabled,
}
#[derive(Default)]
#[cfg_attr(
    not(all(
        feature = "storage",
        feature = "nfc",
        feature = "usb-hid",
        feature = "usb-keyboard",
        feature = "usb-webusb"
    )),
    allow(dead_code)
)] // Reduced profiles exercise the timer without every boot-policy counter.
struct Board {
    scenario: Scenario,
    flags: u32,
    masked: u32,
    armed: u16,
    callbacks: usize,
    formatted: usize,
    mounted: usize,
    installed: usize,
    marked: usize,
    configured: usize,
    silenced: usize,
    usb: usize,
    usb_services: usize,
    clock: u8,
    checks: usize,
    irq: usize,
    ccid: usize,
    hid: usize,
    keyboard: usize,
    webusb: usize,
    presence: usize,
    nfc_loop: usize,
    active: bool,
    led: u8,
    landing: u8,
    painted: usize,
    reports: usize,
    tick: u32,
    low_at: Option<u32>,
    pin_reads: usize,
    bus_prepared: bool,
}
static BOARD: std::sync::LazyLock<std::sync::Mutex<Board>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(Board::default()));
fn board() -> std::sync::MutexGuard<'static, Board> {
    BOARD.lock().unwrap()
}
// Unit substitutions are Rust functions, including nonreturning hardware hooks
// that the bounded runner returns before invoking.
pub(crate) mod hal {
    use super::*;
    pub(crate) unsafe fn ck_board_prepare() {}
    pub(crate) unsafe fn ck_board_clock(mode: u8) {
        board().clock = mode;
    }
    #[cfg(feature = "usb-device")]
    pub(crate) unsafe fn ck_board_crypto_check(which: u8) -> u32 {
        let mut b = board();
        assert_eq!(b.clock, CLOCK_USB_OPERATING);
        assert_eq!(usize::from(which), b.checks);
        b.checks += 1;
        u32::from(b.scenario == CryptoError && which == 1)
    }
    #[cfg(all(feature = "nfc", feature = "usb-device"))]
    pub(crate) unsafe fn ck_platform_now() -> u32 {
        let mut b = board();
        let tick = b.tick;
        b.tick = b.tick.wrapping_add(1);
        tick
    }
    #[cfg(all(feature = "nfc", feature = "usb-device"))]
    pub(crate) unsafe fn ck_board_mode_pin() -> u8 {
        let mut b = board();
        b.pin_reads += 1;
        if b.usb != 0 {
            assert_ne!(b.flags & config::NFC, 0);
            return u8::from(match b.scenario {
                SwitchAtStartup => b.clock == CLOCK_USB_STARTUP,
                SwitchInLoop | DisableNfc | EnableNfc => b.clock == CLOCK_USB_OPERATING,
                ShortPulse => b.tick < 5,
                _ => false,
            });
        }
        if b.low_at.is_some_and(|tick| b.tick >= tick) {
            return 0;
        }
        u8::from(if matches!(b.scenario, Nfc | ResetNfcDisabled) {
            b.nfc_loop == 0
        } else {
            b.scenario == NfcDisabled
        })
    }
    #[cfg(feature = "nfc")]
    pub(crate) unsafe fn ck_board_nfc_prepare() {
        let mut b = board();
        assert!(!b.bus_prepared);
        assert_eq!(b.installed, 1);
        #[cfg(feature = "usb-device")]
        if b.flags & config::NFC != 0 {
            assert!(b.pin_reads > 0, "bus activity preceded mode observation");
        }
        b.bus_prepared = true;
    }
    #[cfg(feature = "nfc")]
    pub(crate) unsafe fn ck_board_nfc_irq_enable() {
        board().irq += 1;
    }
    #[cfg(all(feature = "nfc", feature = "usb-device"))]
    pub(crate) unsafe fn ck_board_reset() -> ! {
        panic!("runner must return Reset")
    }
    pub(crate) unsafe fn ck_board_stack_paint() {
        let mut b = board();
        assert_eq!(b.installed, 1);
        #[cfg(feature = "usb-device")]
        assert_eq!(b.marked, 0);
        b.painted += 1;
    }
    pub(crate) unsafe fn ck_board_stack_report() {
        board().reports += 1;
    }
    #[cfg(feature = "usb-device")]
    pub(crate) unsafe fn ck_board_usb_ready() -> u8 {
        u8::from(board().usb_services != 0)
    }
    pub(crate) unsafe fn ck_platform_led(on: u8) {
        board().led = on;
    }
    #[cfg(feature = "storage")]
    pub(crate) unsafe fn ck_storage_format() -> i32 {
        let mut b = board();
        assert_eq!(b.flags & config::INITIALIZED, 0);
        b.formatted += 1;
        if b.scenario == FormatError { -1 } else { 0 }
    }
    #[cfg(feature = "storage")]
    pub(crate) unsafe fn ck_storage_init() -> i32 {
        let mut b = board();
        b.mounted += 1;
        if b.scenario == MountError { -1 } else { 0 }
    }
    pub(crate) unsafe fn ck_device_delay(milliseconds: i32) {
        assert_eq!(milliseconds, 1);
    }
    pub(crate) unsafe fn ck_timer_arm(milliseconds: u16) {
        let mut b = board();
        assert_ne!(b.masked, 0);
        b.armed = milliseconds;
    }
    pub(crate) fn usb_locked<T>(run: impl FnOnce() -> T) -> T {
        let prior = {
            let mut b = board();
            let prior = b.masked;
            b.masked = 1;
            prior
        };
        let result = run();
        board().masked = prior;
        result
    }
}
pub(crate) mod abi {
    pub(crate) mod engine {
        use super::super::*;
        pub(crate) fn boot_flags<P>() -> Result<u32, canokey_platform_api::StorageError> {
            let b = board();
            if matches!(b.scenario, InvalidConfig | ResetTorn) {
                Err(canokey_platform_api::StorageError::Unavailable)
            } else {
                Ok(b.flags)
            }
        }
        #[cfg(feature = "storage")]
        pub(crate) fn pending_reset<P>() -> Result<bool, canokey_platform_api::StorageError> {
            let mut b = board();
            if matches!(b.scenario, ResetBlank | ResetTorn) {
                b.flags = config::INITIALIZED | config::NFC;
                return Ok(true);
            }
            Ok(false)
        }
        pub(crate) unsafe fn install<P>() -> i32 {
            let flags = {
                let mut b = board();
                assert_eq!(b.mounted, 1 + b.formatted);
                b.installed += 1;
                if b.scenario == ResetNfcDisabled {
                    // Replay from an intact CKCF page with NFC disabled.
                    b.flags = config::DEFAULT_FLAGS | config::INITIALIZED;
                }
                b.flags
            };
            // SAFETY: The transport fixture serializes this call and owns the fake controller state.
            unsafe { ck_device_settings(flags) };
            0
        }
        #[cfg(feature = "storage")]
        pub(crate) fn mark_initialized<P>() -> Result<(), canokey_platform_api::StorageError> {
            let mut b = board();
            assert_eq!(b.formatted, 1);
            assert_eq!(b.installed, 1);
            #[cfg(feature = "nfc")]
            assert_eq!(b.configured, usize::from(cfg!(feature = "usb-device")));
            b.marked += 1;
            if b.scenario == MarkError {
                return Err(canokey_platform_api::StorageError::Uncertain);
            }
            b.flags |= config::INITIALIZED;
            Ok(())
        }
    }
}
#[cfg(feature = "ctap")]
pub(crate) fn ck_core_presence_sample() {
    board().presence += 1;
}
pub(crate) mod transport {
    #[cfg(feature = "nfc")]
    pub(crate) mod nfc {
        use super::super::*;
        #[cfg(not(feature = "usb-device"))]
        pub(crate) unsafe fn ck_nfc_progress() -> u8 {
            1
        }
        pub(crate) fn is_nfc() -> u8 {
            u8::from(board().active)
        }
        pub(crate) unsafe fn ck_nfc_set_mode(active: u8) {
            board().active = active != 0;
        }
        pub(crate) unsafe fn ck_nfc_configure() -> i32 {
            let mut b = board();
            assert!(b.bus_prepared);
            b.configured += 1;
            if b.scenario == NfcSetupError { -1 } else { 0 }
        }
        #[cfg(feature = "usb-device")]
        pub(crate) unsafe fn ck_nfc_silence() -> i32 {
            let mut b = board();
            assert_eq!(b.flags & config::NFC, 0);
            b.silenced += 1;
            0
        }
        pub(crate) unsafe fn init<P>() {
            let b = board();
            assert!(b.active);
            assert_eq!(b.installed, 1);
            assert!(b.bus_prepared);
            assert_eq!(b.configured, usize::from(cfg!(feature = "usb-device")));
            assert_eq!(b.usb, 0);
        }
        pub(crate) unsafe fn poll<P>() {
            board().nfc_loop += 1;
        }
    }
    #[cfg(feature = "usb-device")]
    pub(crate) mod usb {
        use super::super::*;
        pub(crate) unsafe fn service<P>() {
            let mut b = board();
            assert_eq!(b.installed, 1);
            assert_eq!(b.usb, 1);
            assert_eq!(b.hid + b.ccid + b.webusb, 0);
            b.usb_services += 1;
            if b.clock == CLOCK_USB_OPERATING {
                assert_eq!(b.checks, usize::from(CRYPTO_CHECK_COUNT));
                return;
            }
            assert_eq!(b.clock, CLOCK_USB_STARTUP);
            assert_eq!(b.checks, 0);
            // Simulate a persisted ADMIN change delivered before the cable is removed.
            match b.scenario {
                DisableNfc => b.flags &= !config::NFC,
                EnableNfc => b.flags |= config::NFC,
                _ => return,
            }
            let flags = b.flags;
            drop(b);
            // SAFETY: The runner owns the board and the persisted settings notification.
            unsafe { ck_device_settings(flags) };
        }
        pub(crate) unsafe fn ck_usb_set_landing(enabled: u8) {
            board().landing = enabled;
        }
        pub(crate) unsafe fn progress<P>() -> u8 {
            1
        }
        pub(crate) unsafe fn init() {
            let mut b = board();
            assert!(!b.active);
            assert_eq!(b.installed, 1);
            #[cfg(feature = "nfc")]
            assert_eq!(b.configured, 1);
            b.usb += 1;
        }
    }
    #[cfg(feature = "usb-device")]
    pub(crate) mod ccid {
        pub(crate) unsafe fn poll<P>() {
            super::super::board().ccid += 1;
        }
    }
    #[cfg(feature = "usb-hid")]
    pub(crate) mod hid {
        pub(crate) mod link {
            pub(crate) unsafe fn poll<P>() -> u8 {
                super::super::super::board().hid += 1;
                0
            }
        }
    }
    #[cfg(feature = "usb-keyboard")]
    pub(crate) mod keyboard {
        pub(crate) unsafe fn poll_provider<P>() {
            super::super::board().keyboard += 1;
        }
    }
    #[cfg(feature = "usb-webusb")]
    pub(crate) mod webusb {
        pub(crate) unsafe fn poll<P>() {
            super::super::board().webusb += 1;
        }
    }
}
unsafe extern "C" fn timer_callback() {
    let callbacks = {
        let mut b = board();
        assert_eq!(b.armed, 0);
        b.callbacks += 1;
        b.callbacks
    };
    if callbacks == 1 {
        // SAFETY: The transport fixture serializes this call and owns the fake controller state.
        unsafe { super::super::timer::ck_timer_set_timeout(Some(timer_callback), 20) };
    }
}
#[test]
fn device_timer_rearming_cancellation_and_irq_mask() {
    let _guard = crate::TRANSPORT_TEST_LOCK.lock().unwrap();
    *board() = Board::default();
    use super::super::timer::{ck_timer_irq, ck_timer_set_timeout};
    // SAFETY: The transport fixture serializes this call and owns the fake controller state.
    unsafe {
        ck_timer_set_timeout(Some(timer_callback), 10);
        assert_eq!(board().armed, 10);
        assert_eq!(board().masked, 0);
        ck_timer_irq();
        assert_eq!(board().callbacks, 1);
        assert_eq!(board().armed, 20);
        assert_eq!(board().masked, 0);
        ck_timer_irq();
        assert_eq!(board().callbacks, 2);
        assert_eq!(board().armed, 0);
        assert_eq!(board().masked, 0);
        ck_timer_irq();
        assert_eq!(board().callbacks, 2);
        ck_timer_set_timeout(Some(timer_callback), 10);
        ck_timer_set_timeout(None, 0);
        ck_timer_irq();
        assert_eq!(board().callbacks, 2);
        ck_timer_set_timeout(Some(timer_callback), 0);
        ck_timer_irq();
        assert_eq!(board().callbacks, 2);
        board().masked = 1;
        ck_timer_set_timeout(Some(timer_callback), 3);
        assert_eq!(board().masked, 1);
        assert_eq!(board().armed, 3);
        ck_timer_irq();
        assert_eq!(board().masked, 1);
        assert_eq!(board().callbacks, 3);
    }
    board().masked = 0;
}
#[cfg(all(
    feature = "storage",
    feature = "nfc",
    feature = "usb-hid",
    feature = "usb-keyboard",
    feature = "usb-webusb"
))]
#[test]
fn device_boot_modes_failures_settings_and_loop() {
    let _guard = crate::TRANSPORT_TEST_LOCK.lock().unwrap();
    for scenario in [
        Normal,
        Nfc,
        FirstBoot,
        MountError,
        InvalidConfig,
        FormatError,
        NfcSetupError,
        NfcDisabled,
        CryptoError,
        NoIndicators,
        SwitchAtStartup,
        SwitchInLoop,
        ShortPulse,
        DisableNfc,
        EnableNfc,
        ResetNfcDisabled,
    ] {
        let mut flags = config::DEFAULT_FLAGS | config::INITIALIZED;
        if scenario == FirstBoot || scenario == FormatError {
            flags &= !config::INITIALIZED;
        }
        if matches!(scenario, NfcDisabled | EnableNfc | ResetNfcDisabled) {
            flags &= !config::NFC;
        }
        if scenario == NoIndicators {
            flags &= !(config::LED | config::WEBUSB);
        }
        *board() = Board {
            scenario,
            flags,
            ..Board::default()
        };
        // SAFETY: The transport fixture serializes this call and owns the fake controller state.
        let result = unsafe { TestBoot::prepare() }.run(false);
        let b = board();
        match scenario {
            Normal | NfcDisabled | NoIndicators | ShortPulse | DisableNfc => {
                assert_eq!(result, Stop::Iteration);
                assert_eq!(b.formatted, 0);
                assert_eq!(b.mounted, 1 + b.formatted);
                assert_eq!(b.installed, 1);
                assert_eq!(b.marked, 0);
                assert_eq!(b.configured, 1);
                assert_eq!(b.usb, 1);
                assert_eq!(b.checks, 3);
                assert_eq!(b.irq, 0);
                assert_eq!(b.usb_services, 2);
                assert_eq!(b.ccid, 1);
                assert_eq!(b.hid, 1);
                assert_eq!(b.keyboard, 1);
                assert_eq!(b.webusb, 1);
                assert_eq!(b.presence, 1);
                assert_eq!(b.silenced, usize::from(scenario == NfcDisabled));
                assert_eq!(b.landing, u8::from(scenario != NoIndicators));
                assert_eq!(b.led, u8::from(scenario != NoIndicators));
                assert_eq!(b.painted, 1);
                assert_eq!(b.reports, 1);
            }
            SwitchAtStartup | SwitchInLoop | EnableNfc => {
                assert_eq!(result, Stop::Reset);
                assert_eq!(b.usb_services, usize::from(scenario != SwitchAtStartup));
                assert_eq!(b.checks, if scenario == SwitchAtStartup { 0 } else { 3 });
                assert_eq!(b.ccid, 0);
                assert!(b.tick >= 10);
            }
            Nfc | ResetNfcDisabled => {
                assert_eq!(result, Stop::Reset);
                assert_eq!(b.silenced, 0);
                assert!(b.active);
                assert_eq!(b.clock, CLOCK_CONTACTLESS);
                assert_eq!(b.nfc_loop, 1);
                assert_eq!(b.irq, 1);
                assert_eq!(b.usb, 0);
                assert_eq!(
                    b.checks + b.formatted + b.ccid + b.hid + b.keyboard + b.webusb + b.presence,
                    0
                );
            }
            FirstBoot => {
                assert_eq!(result, Stop::Blink(50, 50));
                assert_eq!(b.formatted, 1);
                assert_eq!(b.mounted, 1 + b.formatted);
                assert_eq!(b.installed, 1);
                assert_eq!(b.marked, 1);
                assert_eq!(b.usb, 0);
            }
            MountError => {
                assert_eq!(result, Stop::Blink(10, 1000));
                assert_eq!(b.formatted, 0);
                assert_eq!(b.mounted, 1 + b.formatted);
                assert_eq!(b.installed, 0);
            }
            InvalidConfig => {
                assert_eq!(result, Stop::Blink(10, 1000));
                assert_eq!((b.formatted, b.mounted, b.installed), (0, 1, 0));
            }
            FormatError => {
                assert_eq!(result, Stop::Blink(10, 1000));
                assert_eq!(b.formatted, 1);
                assert_eq!((b.mounted, b.installed), (1, 0));
            }
            NfcSetupError => {
                assert_eq!(result, Stop::Blink(10, 1000));
                assert_eq!(b.installed, 1);
                assert_eq!(b.configured, 1);
                assert_eq!(b.usb, 0);
            }
            CryptoError => {
                assert_eq!(result, Stop::Blink(50, 50));
                assert_eq!(b.checks, 2);
                assert_eq!(b.usb, 1);
                assert_eq!(b.hid, 0);
            }
            _ => unreachable!(),
        }
    }
}

#[cfg(all(feature = "nfc", not(feature = "usb-device")))]
#[test]
fn nfc_only_starts_on_loader_provisioned_chip_even_with_stale_disabled_setting() {
    let _guard = crate::TRANSPORT_TEST_LOCK.lock().unwrap();
    for (scenario, flags) in [
        (Normal, config::INITIALIZED),
        (FirstBoot, 0),
        (ResetBlank, 0),
        (ResetTorn, 0),
    ] {
        *board() = Board {
            flags,
            scenario,
            ..Board::default()
        };
        // SAFETY: The fixture exclusively owns the runtime and hardware.
        assert_eq!(unsafe { TestBoot::prepare() }.run(false), Stop::Iteration);
        let b = board();
        assert_eq!(b.clock, CLOCK_CONTACTLESS);
        assert!(b.active);
        assert_eq!((b.pin_reads, b.silenced, b.usb), (0, 0, 0));
        assert_eq!((b.irq, b.nfc_loop), (1, 1));
        assert_eq!(b.mounted, 1 + b.formatted);
        assert_eq!(b.formatted, usize::from(scenario == FirstBoot));
        assert_eq!(b.marked, usize::from(scenario == FirstBoot));
    }
}

#[cfg(all(feature = "nfc", not(feature = "usb-device")))]
#[test]
fn nfc_only_stops_on_storage_or_configuration_failure() {
    let _guard = crate::TRANSPORT_TEST_LOCK.lock().unwrap();
    for scenario in [MountError, InvalidConfig, FormatError, MarkError] {
        *board() = Board {
            scenario,
            ..Board::default()
        };
        // SAFETY: The fixture exclusively owns the runtime and hardware.
        assert_eq!(
            unsafe { TestBoot::prepare() }.run(false),
            Stop::Blink(10, 1000)
        );
        let b = board();
        assert_eq!(b.nfc_loop, 0);
        assert_eq!(b.marked, usize::from(scenario == MarkError));
    }
}

#[cfg(all(feature = "nfc", feature = "usb-device"))]
#[test]
fn settings_update_landing_but_defer_idle_led_while_contactless() {
    let _guard = crate::TRANSPORT_TEST_LOCK.lock().unwrap();
    *board() = Board {
        active: true,
        ..Board::default()
    };
    // SAFETY: The fixture owns both the device loop and its board callbacks.
    unsafe { ck_device_settings(config::LED | config::WEBUSB) };
    assert_eq!(board().landing, 1);
    assert_eq!(board().led, 0);

    board().active = false;
    // SAFETY: The foreground still owns the board after leaving NFC mode.
    unsafe { ck_device_led_idle() };
    assert_eq!(board().led, 1);
    // SAFETY: No other device operation is active.
    unsafe { ck_device_settings(0) };
    assert_eq!(board().landing, 0);
    assert_eq!(board().led, 0);
}

#[cfg(all(feature = "nfc", feature = "usb-device"))]
#[test]
fn mode_pin_requires_full_high_window_and_handles_wrap() {
    let _guard = crate::TRANSPORT_TEST_LOCK.lock().unwrap();
    // SAFETY: The transport fixture owns the serialized settings and hardware.
    unsafe { ck_device_settings(config::DEFAULT_FLAGS) };
    for low_at in [Some(0), Some(5), Some(10), None] {
        *board() = Board {
            scenario: NfcDisabled,
            low_at,
            ..Board::default()
        };
        // SAFETY: The transport fixture serializes this call and owns the fake controller state.
        let boot = unsafe { TestBoot::prepare() };
        assert_eq!(boot.detect_nfc(false), low_at.is_none());
    }
    *board() = Board {
        scenario: NfcDisabled,
        tick: u32::MAX - 5,
        ..Board::default()
    };
    // SAFETY: The transport fixture serializes this call and owns the fake controller state.
    let boot = unsafe { TestBoot::prepare() };
    assert!(boot.detect_nfc(false));
    assert!(board().pin_reads >= 10);
}

#[cfg(all(
    feature = "storage",
    feature = "nfc",
    feature = "usb-hid",
    feature = "usb-keyboard",
    feature = "usb-webusb"
))]
#[test]
fn device_samples_mode_once_and_keeps_it_until_reset() {
    let _guard = crate::TRANSPORT_TEST_LOCK.lock().unwrap();
    for scenario in [Nfc, NfcDisabled, SwitchAtStartup, SwitchInLoop] {
        let mut flags = config::DEFAULT_FLAGS | config::INITIALIZED;
        if scenario == NfcDisabled {
            flags &= !config::NFC;
        }
        *board() = Board {
            scenario,
            flags,
            ..Board::default()
        };
        // SAFETY: The transport fixture serializes this call and owns the fake controller state.
        let result = unsafe { TestBoot::prepare() }.run(true);
        assert_eq!(result, Stop::Iteration);
        let b = board();
        let nfc = scenario == Nfc;
        assert_eq!(b.tick, 0);
        assert_eq!(b.pin_reads, usize::from(scenario != NfcDisabled));
        assert_eq!(b.active, nfc);
        assert_eq!(b.nfc_loop, usize::from(nfc));
        assert_eq!(b.usb_services, if nfc { 0 } else { 2 });
        assert_eq!(b.ccid, usize::from(!nfc));
    }
}
