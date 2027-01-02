// SPDX-License-Identifier: Apache-2.0
#![cfg(feature = "ctap")]
use canokey_core::{Core, platform_api::*};
#[allow(dead_code)]
mod support;

struct DeviceState {
    time: u64,
    tick_step: u64,
    step: usize,
    touches: &'static [bool],
    connected: bool,
    contactless: bool,
    led: bool,
    idle_led: bool,
    waiting: bool,
}
impl DeviceState {
    fn new(touches: &'static [bool]) -> Self {
        Self {
            time: 0,
            tick_step: 1000,
            step: 0,
            touches,
            connected: true,
            contactless: false,
            led: false,
            idle_led: false,
            waiting: false,
        }
    }
}
impl Device for DeviceState {
    fn now(&mut self) -> u32 {
        self.time as u32
    }
    fn uptime_ms(&mut self) -> u32 {
        self.time.try_into().unwrap_or(u32::MAX)
    }
    fn serial(&mut self, _: &mut [u8; 4]) {
        unreachable!()
    }
    fn contactless(&mut self) -> bool {
        self.contactless
    }
    fn touched(&mut self) -> bool {
        assert!(!self.contactless, "NFC must not poll the touch sensor");
        self.touches.get(self.step).copied().unwrap_or(false)
    }
    fn progress(&mut self) -> bool {
        self.step += 1;
        self.time += self.tick_step;
        self.connected
    }
    fn led(&mut self, on: bool) {
        self.led = on;
    }
    fn led_idle(&mut self) {
        self.led = self.idle_led;
    }
    fn keepalive(&mut self, waiting: bool) {
        self.waiting = waiting;
    }
}
#[derive(Default)]
struct Store {
    removed: bool,
    pin: Vec<u8>,
    fail: bool,
}
impl Storage for Store {
    fn size(&mut self, id: Record) -> Result<u32, StorageError> {
        if id == Record::CtapPin && !self.pin.is_empty() {
            Ok(self.pin.len() as u32)
        } else {
            Err(StorageError::Missing)
        }
    }
    fn load(&mut self, id: Record, out: &mut [u8]) -> Result<usize, StorageError> {
        let len = self.size(id)? as usize;
        out[..len].copy_from_slice(&self.pin);
        Ok(len)
    }
    fn replace(&mut self, id: Record, data: &[u8]) -> Result<(), StorageError> {
        assert_eq!(id, Record::CtapPin);
        self.pin = data.to_vec();
        Ok(())
    }
    fn remove(&mut self, id: Record) -> Result<(), StorageError> {
        assert!((77..181).contains(&id.id()));
        if self.fail {
            return Err(StorageError::Unavailable);
        }
        if id == Record::CtapPin {
            self.pin.clear();
        }
        self.removed = true;
        Ok(())
    }
}
fn run(core: &mut Core, request: &[u8], device: &mut DeviceState, storage: &mut Store) -> u8 {
    let mut crypto = support::Backend::default();
    let mut p = Platform::<canokey_platform_api::BackendTypes<_, _, _, _>> {
        device,
        storage,
        crypto: &mut crypto,
        memory: &support::Backend::default(),
    };
    let status = support::execute(core, &[request], &mut p);
    assert_eq!(status.len(), 1);
    assert_eq!(device.led, device.idle_led);
    assert!(!device.waiting);
    status[0]
}
#[test]
fn selection_requires_fresh_touch_and_restores_idle_led() {
    for idle_led in [false, true] {
        for (touches, connected, expected) in [
            (&[true, false, true, false][..], true, 0x00),
            (&[][..], true, 0x2f),
            (&[][..], false, 0x2d),
        ] {
            let mut device = DeviceState::new(touches);
            device.time = u64::from(u32::MAX) - 5_000;
            device.idle_led = idle_led;
            device.led = idle_led;
            device.connected = connected;
            let mut store = Store::default();
            assert_eq!(
                run(&mut Core::new(), &[0x0b], &mut device, &mut store),
                expected
            );
            if expected == 0 {
                assert_eq!(device.step, 3); // The initial release cannot authorize.
            }
            assert!(!store.removed);
        }
    }
}

const NFC_ONLY: bool = cfg!(all(feature = "ctap-nfc", not(feature = "ctap-usb")));
const RESET: &[u8] = &[0x07];

fn reset_device() -> DeviceState {
    let mut device = DeviceState::new(&[false, true, false]);
    device.contactless = NFC_ONLY;
    device
}

#[test]
fn reset_is_power_on_gated_and_never_erases_before_presence() {
    let mut core = Core::new();
    let mut store = Store::default();
    let mut device = reset_device();
    device.time = 10_001;
    assert_eq!(run(&mut core, RESET, &mut device, &mut store), 0x30);
    assert_eq!(device.step, 0);
    core.reset(
        &mut Platform::<canokey_platform_api::BackendTypes<_, _, _, _>> {
            storage: &mut store,
            device: &mut device,
            crypto: &mut support::Backend::default(),
            memory: &support::Backend::default(),
        },
    );
    assert_eq!(run(&mut core, RESET, &mut device, &mut store), 0x30);
    let mut device = reset_device();
    device.connected = false;
    assert_eq!(run(&mut core, RESET, &mut device, &mut store), 0x2d);
    assert!(!store.removed);
    let mut device = reset_device();
    store.fail = true;
    assert_eq!(run(&mut core, RESET, &mut device, &mut store), 0x7f);
    assert!(!store.removed);
    store.fail = false;
    let mut device = reset_device();
    assert_eq!(run(&mut core, RESET, &mut device, &mut store), 0);
    assert!(store.removed);
}

#[test]
fn reset_rejects_the_unadvertised_transport_before_presence() {
    let mut core = Core::new();
    let mut store = Store::default();
    let mut device = DeviceState::new(&[false, true, false]);
    device.contactless = !NFC_ONLY;
    assert_eq!(run(&mut core, RESET, &mut device, &mut store), 0x27);
    assert_eq!(device.step, 0);
    assert!(!store.removed);
}

#[cfg(any(feature = "ctap-usb", not(feature = "ctap-nfc")))]
#[test]
fn long_reset_requires_five_seconds_and_release() {
    const ENABLE_LONG_TOUCH: &[u8] = &[0x0d, 0xa1, 0x01, 0x04];
    let mut core = Core::new();
    let mut store = Store::default();
    let mut device = reset_device();
    assert_eq!(
        run(&mut core, ENABLE_LONG_TOUCH, &mut device, &mut store),
        0
    );
    device.contactless = true;
    assert_eq!(run(&mut core, RESET, &mut device, &mut store), 0x27);
    assert!(!store.removed);

    // One tick between press and release. Two short presses cannot be combined.
    for hold in [500, 4_999] {
        let mut device = DeviceState::new(&[false, true, false, true, false]);
        device.tick_step = hold;
        assert_eq!(run(&mut core, RESET, &mut device, &mut store), 0x2f);
        assert!(!store.removed);
    }
    // Holding through the timeout without releasing must not erase anything.
    let mut device = DeviceState::new(&[false, true, true, true, true, true]);
    device.tick_step = 5_000;
    assert_eq!(run(&mut core, RESET, &mut device, &mut store), 0x2f);
    assert!(!store.removed);
    // The request is in the window. A pre-existing hold cannot authorize
    // reset, and the new five-second hold can finish after the window closes.
    let mut device = DeviceState::new(&[
        true, true, true, true, true, false, true, true, true, true, true, false,
    ]);
    device.time = 10_000;
    assert_eq!(run(&mut core, RESET, &mut device, &mut store), 0);
    assert_eq!(device.step, 11);
    assert!(store.removed);
    assert!(store.pin.is_empty());
}

#[test]
fn credential_scan_errors_do_not_publish_or_cache_capacity() {
    struct ScanStore(Result<usize, StorageError>);
    impl Storage for ScanStore {
        fn size(&mut self, id: Record) -> Result<u32, StorageError> {
            if Some(id) == Record::ctap_group(0) {
                self.0.map(|n| n as u32)
            } else {
                Err(StorageError::Missing)
            }
        }
        fn load(&mut self, id: Record, out: &mut [u8]) -> Result<usize, StorageError> {
            if Some(id) == Record::ctap_group(0) {
                out[0] = 0xff;
                self.0
            } else {
                Err(StorageError::Missing)
            }
        }
        fn replace(&mut self, _: Record, _: &[u8]) -> Result<(), StorageError> {
            panic!("capacity queries must not rewrite records");
        }
    }
    let mut core = Core::new();
    let mut baseline = Vec::new();
    for result in [
        Err(StorageError::Missing),
        Err(StorageError::Unavailable),
        Err(StorageError::Uncertain),
        Ok(1), // corrupt resident record, not an empty slot
        Err(StorageError::Missing),
    ] {
        let mut p = Platform::<canokey_platform_api::BackendTypes<_, _, _, _>> {
            storage: &mut ScanStore(result),
            crypto: &mut support::Backend::default(),
            device: &mut support::Backend::default(),
            memory: &support::Backend::default(),
        };
        let response = support::execute(&mut core, &[&[0x04]], &mut p);
        if matches!(result, Err(StorageError::Missing)) {
            assert!(response.len() > 256 && response[0] == 0);
            if baseline.is_empty() {
                baseline = response;
            } else {
                assert_eq!(response, baseline);
            }
        } else {
            assert_eq!(response, [0x7f]);
        }
    }
}

#[test]
fn stale_native_lease_cannot_touch_a_replacement_or_preempt_its_response() {
    use canokey_core::runtime::owners::{OWNER_CCID, OWNER_INVALID, OWNER_WEBUSB};
    let mut core = Core::new();
    support::with_platform(&mut support::Backend::default(), |p| {
        // Retain the FIDO APDU applet so that a stray end_frame would
        // otherwise cancel the native CBOR parser in the same workspace.
        let select = core.receive(OWNER_CCID, b"\x00\xa4\x04\x00\x08\xf0CANOFID\x00", p);
        assert_eq!(core.transmit(select, &mut [0; 10], p).unwrap(), 10);
        core.begin_frame(OWNER_CCID, 4, p).unwrap();
        assert!(core.begin_ctap(p).is_none());
        core.abort_request(OWNER_CCID, p);
        let old = core.begin_ctap(p).unwrap();
        assert!(core.finish_hid_request(&old, p).is_err());
        core.consume_hid_request(&old, &[0x04]).unwrap();
        assert!(core.begin_ctap(p).is_none());
        assert!(core.begin_frame(OWNER_CCID, 4, p).is_err());
        assert_eq!(core.owner(), Some(OWNER_CCID));
        core.reset_hid(p);

        let current = core.begin_ctap(p).unwrap();
        assert!(core.consume_hid_request(&old, &[0x08]).is_err());
        core.consume_hid_request(&current, &[0x04]).unwrap();
        assert!(core.begin_frame(OWNER_CCID, 4, p).is_err());
        core.end_frame(p);
        assert!(core.finish_hid_request(&old, p).is_err());
        assert!(core.finish_hid_request(&current, p).unwrap() > 256);
        assert!(core.finish_hid_request(&current, p).is_err());
        let mut byte = [0xff];
        assert!(core.read_ctap(&old, 0, &mut byte, p).is_err());
        assert_eq!(byte, [0xff]);
        core.close_ctap(old, p);
        assert!(core.begin_frame(OWNER_CCID, 4, p).is_err());
        core.read_ctap(&current, 0, &mut byte, p).unwrap();
        assert_eq!(byte, [0]);
        core.close_ctap(current, p);

        let native = core.owner();
        for (owner, length) in [(OWNER_INVALID, 4), (OWNER_WEBUSB, 4), (OWNER_CCID, 0)] {
            assert!(core.begin_frame(owner, length, p).is_err());
            assert_eq!(core.owner(), native);
        }
        core.begin_frame(OWNER_CCID, 4, p).unwrap();
        assert_eq!(core.owner(), Some(OWNER_CCID));
    });
}

#[test]
fn stale_native_close_cannot_cancel_a_parsing_replacement() {
    let mut core = Core::new();
    support::with_platform(&mut support::Backend::default(), |p| {
        let old = core.begin_ctap(p).unwrap();
        core.consume_hid_request(&old, &[0x04]).unwrap();
        core.reset_hid(p);

        let current = core.begin_ctap(p).unwrap();
        core.consume_hid_request(&current, &[0x04]).unwrap();
        core.close_ctap(old, p);
        assert!(core.finish_hid_request(&current, p).unwrap() > 256);
        let mut byte = [0xff];
        core.read_ctap(&current, 0, &mut byte, p).unwrap();
        assert_eq!(byte, [0]);
        core.close_ctap(current, p);
    });
}

#[test]
fn hid_agreement_survives_card_commands_but_not_apdu_fido_or_reset() {
    use canokey_core::runtime::owners::OWNER_CCID;
    // ClientPIN protocol 2 getKeyAgreement, native and in a FIDO APDU.
    const AGREEMENT: &[u8] = &[0x06, 0xa2, 0x01, 0x02, 0x02, 0x02];
    const AGREEMENT_APDU: &[u8] = b"\x80\x10\x00\x00\x06\x06\xa2\x01\x02\x02\x02\x00";
    const SELECT_FIDO: &[u8] = b"\x00\xa4\x04\x00\x08\xf0CANOFID\x00";
    const SELECT_UNKNOWN: &[u8] = b"\x00\xa4\x04\x00\x05\xa1\x02\x03\x04\x05";
    const SELECT_OATH: &[u8] = b"\x00\xa4\x04\x00\x07\xa0\x00\x00\x05\x27\x21\x01";
    const GET_DATA: &[u8] = b"\x00\xca\x00\x00\x00";
    fn card(core: &mut Core, apdu: &[u8], p: &mut Platform<'_, impl Backends>) {
        let mut reply = core.receive(OWNER_CCID, apdu, p);
        let mut out = [0; 258];
        loop {
            let n = core.transmit(reply, &mut out, p).unwrap();
            if out[n - 2] != 0x61 {
                break;
            }
            reply = core.receive(OWNER_CCID, b"\x00\xc0\x00\x00\x00", p);
        }
    }
    // Each new private key proves that the previous session was revoked.
    for (apdus, keys) in [
        (&[][..], 1),
        (&[GET_DATA][..], 1),
        (&[SELECT_UNKNOWN], 1),
        (&[SELECT_OATH, GET_DATA], 1),
        (&[SELECT_FIDO], 1),
        (&[SELECT_FIDO, SELECT_UNKNOWN], 1),
        (&[SELECT_FIDO, SELECT_OATH], 1),
        // The card client and the next HID client each need their own key.
        (&[SELECT_FIDO, AGREEMENT_APDU], 3),
        (&[SELECT_FIDO, AGREEMENT_APDU, AGREEMENT_APDU], 3),
        (&[SELECT_FIDO, AGREEMENT_APDU, SELECT_OATH], 3),
    ] {
        let mut backend = support::Backend::default();
        support::with_platform(&mut backend, |p| {
            let mut core = Core::new();
            assert_eq!(support::execute(&mut core, &[AGREEMENT], p)[0], 0);
            for apdu in apdus {
                card(&mut core, apdu, p);
            }
            assert_eq!(support::execute(&mut core, &[AGREEMENT], p)[0], 0);
        });
        assert_eq!(backend.generated, keys, "{apdus:02x?}");
    }
    type Reset = fn(&mut Core);
    let resets: [Reset; 2] = [
        |core| support::with_platform(&mut support::Backend::default(), |p| core.reset_hid(p)),
        |core| support::with_platform(&mut support::Backend::default(), |p| core.reset(p)),
    ];
    for reset in resets {
        let mut backend = support::Backend::default();
        let mut core = Core::new();
        support::with_platform(&mut backend, |p| {
            support::execute(&mut core, &[AGREEMENT], p);
            card(&mut core, GET_DATA, p);
            reset(&mut core);
            support::execute(&mut core, &[AGREEMENT], p);
        });
        assert_eq!(backend.generated, 2);
    }
}
