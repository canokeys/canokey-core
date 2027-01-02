// SPDX-License-Identifier: Apache-2.0
//! Real USB, CCID, HID, WebUSB and applets with direct Rust capability fakes.
use canokey_ffi::{
    ck_hid_executing,
    entry::{ccid, engine, hid, usb, webusb},
};
#[cfg(feature = "piv")]
use canokey_platform_api::{Record, Storage};
use canokey_protocol::{ccid as ccid_wire, ctaphid as hid_wire, usb as usb_wire};
use canokey_test_card::transport::{self, clean_scratch};
use lifecycle_irq::Fake;
use std::cell::RefCell;
#[cfg(not(feature = "transport-nfc"))]
#[path = "usb_sessions/device_loop.rs"]
mod device_loop;
#[path = "usb_sessions/envelopes.rs"]
mod envelopes;
#[path = "usb_sessions/lifecycle_irq.rs"]
mod lifecycle_irq;
#[cfg(feature = "transport-nfc")]
#[path = "usb_sessions/nfc_source.rs"]
mod nfc_source;
#[path = "usb_sessions/portable.rs"]
mod portable;
#[cfg(feature = "transport-nfc")]
#[path = "usb_sessions/portable_nfc.rs"]
mod portable_nfc;
#[path = "usb_sessions/portable_webusb.rs"]
mod portable_webusb;
const PACKET_BYTES: usize = usb_wire::DATA_PACKET_BYTES;
const CONTROL_BYTES: usize = usb_wire::EP0_PACKET_BYTES;
const APDU_RESPONSE_BYTES: usize = 256 + 2;
// CCID header plus a maximum short APDU response and its two-byte status word.
const RESPONSE_BYTES: usize = ccid_wire::HEADER + APDU_RESPONSE_BYTES;
// Extended APDU header and Le surround the bounded standalone CTAP body.
const EXTENDED_APDU_BYTES: usize = 7 + canokey_core::config::CTAP_MAX_REQUEST + 2;
// Delays exceed the removed session expiry and exercise wrapping ticks.
const IDLE_GAP_MS: u32 = 3000;
// SELECT ADMIN, verify factory PIN, query authorization and a one-byte config window.
const SELECT_ADMIN: &[u8] = &[0, 0xa4, 4, 0, 5, 0xf0, 0, 0, 0, 0];
const VERIFY: &[u8] = b"\x00\x20\x00\x00\x06123456";
const QUERY: &[u8] = &[0, 0x20, 0, 0];
const PARTIAL_CONFIG: &[u8] = &[0, 0x43, 0, 0, 1];
const NONCE: &[u8] = &[1, 2, 3, 4, 5, 6, 7, 8];
const GET_RESPONSE: &[u8] = &[0, 0xc0, 0, 0, 1];
const REST: &[u8] = &[0, 0xc0, 0, 0, 0];
// SELECT FIDO; short GetInfo with Le=1 leaves a file-backed response.
const SELECT_FIDO: &[u8] = b"\x00\xa4\x04\x00\x08\xf0CANOFID";
const INFO_SHORT: &[u8] = &[0x80, 0x10, 0, 0, 1, 4, 1];
struct Hardware {
    masked: u32,
    now: u64,
    address: u8,
    ready: bool,
    opened: [bool; 8],
    halted: [bool; 8],
    pending: [bool; 4],
    packets: [[u8; PACKET_BYTES]; 4],
    lengths: [usize; 4],
    submissions: [usize; 4],
    receives: [usize; 4],
    inject_after_unlock: usize,
    injected: Vec<u8>,
    sequence: u8,
    presence_stage: u8,
    presence_cid: u32,
}
thread_local! {
    static HW: RefCell<Hardware> = const { RefCell::new(Hardware {
        masked: 1, now: 0, address: 0, ready: false, opened: [false; 8],
        halted: [false; 8], pending: [false; 4], packets: [[0; PACKET_BYTES]; 4],
        lengths: [0; 4], submissions: [0; 4], receives: [0; 4], inject_after_unlock: 0,
        injected: Vec::new(), sequence: 0, presence_stage: 0, presence_cid: 0,
    }) };
}
fn hw<T>(run: impl FnOnce(&mut Hardware) -> T) -> T {
    HW.with(|h| run(&mut h.borrow_mut()))
}
fn ix(ep: u8) -> usize {
    usize::from((ep & 3) * 2 + (ep >> 7))
}
fn endpoint(ep: u8) -> usize {
    usize::from(ep & usb_wire::ENDPOINT_NUMBER_MASK)
}
fn advance(ms: u32) {
    hw(|h| h.now += u64::from(ms));
}
fn elapsed() -> u64 {
    hw(|h| h.now)
}
fn now() -> u32 {
    elapsed() as u32
}
fn pending(ep: u8) -> bool {
    hw(|h| h.pending[endpoint(ep)])
}
fn packet(ep: u8) -> Vec<u8> {
    hw(|h| h.packets[endpoint(ep)][..h.lengths[endpoint(ep)]].to_vec())
}
fn sequence() -> u8 {
    hw(|h| h.sequence)
}
fn next_sequence() -> u8 {
    hw(|h| {
        h.sequence = h.sequence.wrapping_add(1);
        h.sequence
    })
}
#[unsafe(no_mangle)]
extern "C" fn ck_platform_now() -> u32 {
    now()
}
#[unsafe(no_mangle)]
extern "C" fn ck_device_delay(ms: i32) {
    assert!(ms >= 0);
    advance(ms as u32);
    portable_webusb::drain_during_delay();
}
#[unsafe(no_mangle)]
extern "C" fn ck_timer_arm(_: u16) {}
#[unsafe(no_mangle)]
extern "C" fn ck_usb_dcd_lock() -> u32 {
    hw(|h| {
        let mask = h.masked;
        h.masked = 1;
        mask
    })
}
#[unsafe(no_mangle)]
extern "C" fn ck_usb_dcd_unlock(mask: u32) {
    let injected = hw(|h| {
        h.masked = mask;
        if mask == 0 && h.inject_after_unlock != 0 {
            h.inject_after_unlock -= 1;
            if h.inject_after_unlock == 0 {
                return Some(h.injected.clone());
            }
        }
        None
    });
    if let Some(bytes) = injected {
        assert_eq!(out(usb_wire::EP_CCID, &bytes), 0);
    }
}
#[unsafe(no_mangle)]
extern "C" fn ck_usb_dcd_start() {
    hw(|h| assert_ne!(h.masked, 0));
}
#[unsafe(no_mangle)]
extern "C" fn ck_usb_dcd_enable_irq() {
    hw(|h| assert_ne!(h.masked, 0));
}
#[unsafe(no_mangle)]
extern "C" fn ck_usb_dcd_stop() {
    hw(|h| assert_ne!(h.masked, 0));
}
#[unsafe(no_mangle)]
extern "C" fn ck_usb_dcd_open(ep: u8) {
    hw(|h| {
        assert_ne!(h.masked, 0);
        h.opened[ix(ep)] = true;
        h.halted[ix(ep)] = false;
    });
}
#[unsafe(no_mangle)]
extern "C" fn ck_usb_dcd_close(ep: u8) {
    hw(|h| {
        assert_ne!(h.masked, 0);
        h.opened[ix(ep)] = false;
        if ep & usb_wire::DIRECTION_IN != 0 {
            h.pending[endpoint(ep)] = false;
        }
    });
}
#[unsafe(no_mangle)]
extern "C" fn ck_usb_dcd_stall(ep: u8, halt: u8) {
    hw(|h| {
        assert_ne!(h.masked, 0);
        h.halted[ix(ep)] = halt != 0;
    });
}
#[unsafe(no_mangle)]
extern "C" fn ck_usb_dcd_address(address: u8) {
    hw(|h| {
        assert_ne!(h.masked, 0);
        h.address = address;
    });
}
#[unsafe(no_mangle)]
extern "C" fn ck_usb_dcd_ready(ready: u8) {
    hw(|h| {
        assert_ne!(h.masked, 0);
        h.ready = ready != 0;
    });
}
#[unsafe(no_mangle)]
extern "C" fn ck_usb_dcd_receive(ep: u8) {
    hw(|h| {
        assert!(h.masked != 0 && h.opened[ix(ep)]);
        h.receives[endpoint(ep)] += 1;
    });
}
#[unsafe(no_mangle)]
unsafe extern "C" fn ck_usb_dcd_write(ep: u8, bytes: *const u8, length: u16) -> u8 {
    hw(|h| {
        let index = endpoint(ep);
        assert!(
            h.masked != 0
                && h.opened[ix(ep)]
                && ep & usb_wire::DIRECTION_IN != 0
                && !h.pending[index]
        );
        let n = usize::from(length);
        assert!(
            n <= if index == 0 {
                CONTROL_BYTES
            } else {
                PACKET_BYTES
            }
        );
        if n != 0 {
            h.packets[index][..n].copy_from_slice(unsafe { std::slice::from_raw_parts(bytes, n) });
        }
        h.lengths[index] = n;
        h.pending[index] = true;
        h.submissions[index] += 1;
        1
    })
}
fn out(ep: u8, bytes: &[u8]) -> u8 {
    unsafe { usb::out_event(ep, bytes.as_ptr(), bytes.len() as u16) }
}
fn complete(ep: u8) {
    hw(|h| {
        assert!(h.pending[endpoint(ep)]);
        h.pending[endpoint(ep)] = false;
    });
    unsafe { usb::in_event(ep) };
}
fn setup(kind: u8, request: u8, value: u16, index: u16, length: u16) {
    let mut bytes = [kind, request, 0, 0, 0, 0, 0, 0];
    bytes[2..4].copy_from_slice(&value.to_le_bytes());
    bytes[4..6].copy_from_slice(&index.to_le_bytes());
    bytes[6..8].copy_from_slice(&length.to_le_bytes());
    setup_packet(&bytes);
}
fn setup_packet(bytes: &[u8; 8]) {
    // SAFETY: The simulated IRQ has exclusive control of EP0 and supplies
    // all eight bytes of the SETUP packet for this synchronous call.
    unsafe { usb::setup(bytes.as_ptr(), bytes.len() as u16) };
}
fn status() {
    assert!(pending(0) && packet(0).is_empty());
    complete(usb_wire::DIRECTION_IN);
}
fn read_control() -> Vec<u8> {
    let mut result = Vec::new();
    while pending(0) {
        result.extend(packet(0));
        assert!(result.len() <= APDU_RESPONSE_BYTES);
        complete(usb_wire::DIRECTION_IN);
    }
    assert_eq!(out(0, &[]), 1);
    result
}
fn configure() {
    unsafe { usb::init() };
    hw(|h| assert!(h.masked != 0 && h.address == 0 && !h.ready));
    setup(0, usb_wire::SET_ADDRESS, 17, 0, 0);
    hw(|h| assert_eq!(h.address, 17));
    status();
    setup(0, usb_wire::SET_CONFIGURATION, 1, 0, 0);
    assert!(!hw(|h| h.ready) && unsafe { usb::configured() } != 0);
    status();
    service_usb();
    assert!(hw(|h| h.ready));
}
fn service_usb() {
    assert!(!lifecycle_irq::active());
    // SAFETY: Only the single-threaded foreground services lifecycle events
    // for this Fake. Injected interrupts publish flags and never service them.
    unsafe { usb::service::<Fake>() };
}
fn ccid_poll() {
    unsafe { ccid::poll::<Fake>() };
}
fn hid_poll() {
    unsafe { hid::poll::<Fake>() };
}
fn web_poll() {
    unsafe { webusb::poll::<Fake>() };
}
fn loops() {
    service_usb();
    ccid_poll();
    hid_poll();
    web_poll();
}
#[track_caller]
fn sw(bytes: &[u8], expected: u16) {
    assert!(bytes.len() >= 2);
    assert_eq!(
        u16::from_be_bytes(bytes[bytes.len() - 2..].try_into().unwrap()),
        expected
    );
}
fn ccid_request(command: u8, apdu: &[u8], sequence: u8) -> Vec<u8> {
    let mut request = vec![0; ccid_wire::HEADER];
    request[0] = command;
    request[1..5].copy_from_slice(&(apdu.len() as u32).to_le_bytes());
    request[ccid_wire::SEQUENCE_OFFSET] = sequence;
    request.extend_from_slice(apdu);
    request
}
fn ccid_send(command: u8, apdu: &[u8]) {
    assert!(apdu.len() <= EXTENDED_APDU_BYTES);
    let request = ccid_request(command, apdu, next_sequence());
    for part in request.chunks(PACKET_BYTES) {
        assert_eq!(out(usb_wire::EP_CCID, part), 0);
        ccid_poll();
    }
}
fn ccid_read_result(state: u8, error: u8) -> Vec<u8> {
    let mut bytes = Vec::new();
    for _ in 0..20 {
        ccid_poll();
        if !pending(usb_wire::EP_CCID) {
            break;
        }
        bytes.extend(packet(usb_wire::EP_CCID));
        assert!(bytes.len() <= RESPONSE_BYTES);
        complete(usb_wire::EP_CCID_IN);
    }
    ccid_poll();
    assert!(bytes.len() >= ccid_wire::HEADER);
    assert_eq!((bytes[6], bytes[7], bytes[8]), (sequence(), state, error));
    assert_eq!(
        bytes.len(),
        ccid_wire::HEADER + u32::from_le_bytes(bytes[1..5].try_into().unwrap()) as usize
    );
    bytes
}
fn ccid_read_state(state: u8) -> Vec<u8> {
    ccid_read_result(state, ccid_wire::SUCCESS_ERROR)
}
fn ccid_read() -> Vec<u8> {
    ccid_read_state(0)
}
#[track_caller]
fn ccid_apdu(apdu: &[u8], expected: u16) {
    ccid_send(ccid_wire::TRANSFER, apdu);
    sw(&ccid_read()[ccid_wire::HEADER..], expected);
}
fn ccid_drain() {
    for _ in 0..16 {
        ccid_send(ccid_wire::TRANSFER, REST);
        let bytes = ccid_read();
        if bytes[bytes.len() - 2] != 0x61 {
            sw(&bytes[ccid_wire::HEADER..], 0x9000);
            return;
        }
    }
    panic!("response did not terminate");
}
fn web_send(apdu: &[u8]) {
    assert!(apdu.len() <= 288);
    setup(0x41, 0, 0, 1, apdu.len() as u16);
    if hw(|h| h.halted[1]) {
        return;
    }
    for part in apdu.chunks(CONTROL_BYTES) {
        assert_eq!(out(0, part), 0);
        web_poll();
        if hw(|h| h.halted[1]) {
            return;
        }
    }
    if pending(0) {
        status();
    }
}
#[track_caller]
fn web_apdu(apdu: &[u8], expected: u16) {
    web_send(apdu);
    assert!(!hw(|h| h.halted[1]));
    setup(0xc1, 1, 0, 1, 256);
    sw(&read_control(), expected);
}
fn hid_packet(cid: u32, command: u8, length: usize) -> [u8; PACKET_BYTES] {
    let mut report = [0; PACKET_BYTES];
    report[..4].copy_from_slice(&cid.to_be_bytes());
    report[4] = command;
    report[5..7].copy_from_slice(&(length as u16).to_be_bytes());
    report
}
fn hid_send(cid: u32, command: u8, body: &[u8]) {
    assert!(body.len() <= canokey_core::config::CTAP_MAX_REQUEST);
    let mut report = hid_packet(cid, command, body.len());
    let first = body
        .len()
        .min(PACKET_BYTES - hid_wire::INITIAL_HEADER_BYTES);
    report[7..7 + first].copy_from_slice(&body[..first]);
    assert_eq!(out(usb_wire::EP_HID, &report), 0);
    hid_poll();
    for (sequence, part) in body[first..]
        .chunks(PACKET_BYTES - hid_wire::CONTINUATION_HEADER_BYTES)
        .enumerate()
    {
        let mut report = hid_packet(cid, sequence as u8, 0);
        report[5..5 + part.len()].copy_from_slice(part);
        assert_eq!(out(usb_wire::EP_HID, &report), 0);
        hid_poll();
    }
}
// Stop at the final IN completion so the caller can queue the next report
// before the foreground retires this response.
fn hid_receive(cid: u32, command: u8) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut total = 0;
    let mut sequence = 0;
    loop {
        hid_poll();
        assert!(pending(usb_wire::EP_HID));
        let report = packet(usb_wire::EP_HID);
        assert_eq!(report.len(), PACKET_BYTES);
        assert_eq!(u32::from_be_bytes(report[..4].try_into().unwrap()), cid);
        let offset = if bytes.is_empty() {
            assert_eq!(report[4], command);
            total = usize::from(u16::from_be_bytes(report[5..7].try_into().unwrap()));
            hid_wire::INITIAL_HEADER_BYTES
        } else {
            assert_eq!(report[4], sequence);
            sequence += 1;
            hid_wire::CONTINUATION_HEADER_BYTES
        };
        assert!(total > 0 && total <= 1100);
        let n = (total - bytes.len()).min(PACKET_BYTES - offset);
        bytes.extend_from_slice(&report[offset..offset + n]);
        complete(usb_wire::EP_HID_IN);
        if bytes.len() == total {
            return bytes;
        }
    }
}
fn hid_read(cid: u32, command: u8) -> Vec<u8> {
    let bytes = hid_receive(cid, command);
    hid_poll();
    assert!(!pending(usb_wire::EP_HID));
    assert_eq!(unsafe { hid::active() }, 0);
    bytes
}
fn echo(cid: u32) {
    hid_send(cid, hid_wire::PING, NONCE);
    assert_eq!(hid_read(cid, hid_wire::PING), NONCE);
}
fn getinfo_after_ping(cid: u32) {
    hid_send(cid, hid_wire::PING, NONCE);
    assert_eq!(hid_receive(cid, hid_wire::PING), NONCE);
    // The next poll retires PING and starts GetInfo in the same turn.
    hid_send(cid, hid_wire::CBOR, &[0x04]);
}
#[track_caller]
fn expect_busy_after_ping(cid: u32) {
    getinfo_after_ping(cid);
    assert_eq!(
        hid_read(cid, hid_wire::ERROR),
        [hid_wire::Error::Busy as u8]
    );
}
fn progress() -> bool {
    advance(1);
    if hw(|h| h.presence_stage != 0) {
        presence_progress();
    }
    unsafe { usb::progress::<Fake>() != 0 }
}
fn presence_progress() {
    assert!(lifecycle_irq::active());
    assert_ne!(unsafe { ck_hid_executing() }, 0);
    if pending(usb_wire::EP_HID) {
        complete(usb_wire::EP_HID_IN);
    }
    let stage = hw(|h| h.presence_stage);
    let mut poll = ccid_request(ccid_wire::SLOT_STATUS, &[], 0x37);
    match stage {
        1 => {
            assert_eq!(out(usb_wire::EP_CCID, &poll), 0);
        }
        2 => {
            assert_eq!(
                packet(usb_wire::EP_CCID),
                [
                    ccid_wire::STATUS,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0x37,
                    0,
                    ccid_wire::SUCCESS_ERROR,
                    0
                ]
            );
            poll[6] = 0x38;
            assert_eq!(out(usb_wire::EP_CCID, &poll), 0);
        }
        3 => {
            assert!(pending(usb_wire::EP_CCID));
            assert_eq!(packet(usb_wire::EP_CCID)[6], 0x37);
            complete(usb_wire::EP_CCID_IN);
        }
        4 => {
            assert_eq!(
                packet(usb_wire::EP_CCID),
                [
                    ccid_wire::STATUS,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0x38,
                    0,
                    ccid_wire::SUCCESS_ERROR,
                    0
                ]
            );
            complete(usb_wire::EP_CCID_IN);
            poll[0] = ccid_wire::POWER_ON;
            poll[6] = 0x39;
            assert_eq!(out(usb_wire::EP_CCID, &poll), 0);
        }
        5 => {
            assert!(!pending(usb_wire::EP_CCID));
            let cid = hw(|h| h.presence_cid);
            assert_eq!(
                out(usb_wire::EP_HID, &hid_packet(cid, hid_wire::CANCEL, 0)),
                0
            );
        }
        _ => panic!("unexpected presence stage"),
    }
    hw(|h| h.presence_stage = if stage == 5 { 0 } else { stage + 1 });
}
fn main() {
    #[cfg(feature = "transport-nfc")]
    if std::env::args().nth(1).as_deref() == Some("--nfc-source-faults") {
        nfc_source::run();
        return;
    }
    transport::device_hooks(elapsed, progress);
    #[cfg(not(feature = "transport-nfc"))]
    match std::env::args().nth(1).as_deref() {
        Some("--bus-reset") => device_loop::run(true),
        Some("--reconfigure") => device_loop::run(false),
        _ => (),
    }
    assert_eq!(unsafe { engine::install::<Fake>() }, 0);
    configure();
    loops();
    if std::env::args().nth(1).as_deref() == Some("--ccid-wire") {
        portable::run();
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("--webusb-wire") {
        portable_webusb::run(false);
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("--usb-wire") {
        portable_webusb::run(true);
        return;
    }
    #[cfg(feature = "transport-nfc")]
    if std::env::args().nth(1).as_deref() == Some("--nfc-wire") {
        portable_nfc::run();
        return;
    }
    assert_eq!(lifecycle_irq::operations(), 0, "boot and idle polls");
    #[cfg(not(feature = "transport-nfc"))]
    keyboard_after_configuration();
    explicit_selection();
    let cid = ownership_and_pending();
    preemption(cid);
    ccid_reservation_and_reply_buffers();
    interface_resets(cid);
    ccid_abort();
    reply_deadlines();
    applet_streams(cid);
    power_and_irq(cid);
    staging_and_presence(cid);
    envelopes::run();
    envelopes::capacity(cid);
    startup_lifecycle(cid);
    lifecycle_irq::run();
    println!("USB shared session correctness passed");
}

#[cfg(not(feature = "transport-nfc"))]
fn keyboard_after_configuration() {
    use canokey_ffi::entry::keyboard;
    const TOGGLE: &[u8] = &[0xff, 0xee, 0xff, 0xee];
    lifecycle_irq::reconfigure(false);
    let request = ccid_request(ccid_wire::TRANSFER, TOGGLE, next_sequence());
    assert_eq!(out(usb_wire::EP_CCID, &request), 0);
    loops();
    sw(&ccid_read()[ccid_wire::HEADER..], 0x9000);
    for web in [false, true] {
        if web {
            web_apdu(SELECT_ADMIN, 0x9000);
            web_apdu(TOGGLE, 0x9000);
            advance(IDLE_GAP_MS);
            web_poll();
        }
        // SAFETY: Only the serialized fixture runs the installed foreground.
        unsafe { keyboard::poll::<Fake>() };
        assert!(pending(usb_wire::EP_KEYBOARD));
        assert_eq!(packet(usb_wire::EP_KEYBOARD), [0, 0, 0, 0, 0, 0, 0, 1]);
        complete(usb_wire::EP_KEYBOARD_IN);
        assert_eq!(packet(usb_wire::EP_KEYBOARD), [0; 8]);
        complete(usb_wire::EP_KEYBOARD_IN);
        unsafe { keyboard::poll::<Fake>() };
    }
    web_apdu(QUERY, 0x63c3);
    lifecycle_irq::reconfigure(false);
    loops();
}

fn startup_lifecycle(cid: u32) {
    fn reset_and_service() {
        unsafe { usb::bus_reset() };
        assert_eq!(unsafe { usb::configured() }, 0);
        assert!(!hw(|h| h.ready));
        service_usb();
        clean_scratch();
        assert_eq!(unsafe { hid::busy() }, 0);
        let leases = transport::scratch(|s| s.leases);
        service_usb();
        assert_eq!(transport::scratch(|s| s.leases), leases);
        assert!(!pending(usb_wire::EP_CCID) && !pending(usb_wire::EP_HID));
        setup(0, usb_wire::SET_ADDRESS, 17, 0, 0);
        status();
        setup(0, usb_wire::SET_CONFIGURATION, 1, 0, 0);
        status();
        service_usb();
    }

    reset_and_service();
    // Begin PKE-backed HID RX, then lose configuration before the remaining
    // fragments arrive. The enumeration service must release it without poll.
    let mut first = hid_packet(cid, hid_wire::CBOR, 300);
    first[hid_wire::INITIAL_HEADER_BYTES] = 6;
    assert_eq!(out(usb_wire::EP_HID, &first), 0);
    hid_poll();
    assert_ne!(transport::scratch(|s| s.owner), 0);
    reset_and_service();

    // The same service closes a retained WebUSB session and its PIN grant.
    web_apdu(SELECT_ADMIN, 0x9000);
    web_apdu(VERIFY, 0x9000);
    reset_and_service();
    let before = lifecycle_irq::operations();
    web_apdu(SELECT_ADMIN, 0x9000);
    assert_eq!(lifecycle_irq::operations(), before + 1);
    web_apdu(QUERY, 0x63c3);
    reset_and_service();

    // Configuration can become ready between the boot loop's query and its
    // service call. Queued application work must still await the normal poll.
    let command = ccid_request(ccid_wire::POWER_ON, &[], next_sequence());
    assert_eq!(out(usb_wire::EP_CCID, &command), 0);
    service_usb();
    assert!(!pending(usb_wire::EP_CCID));
    assert!(!ccid_read().is_empty());
    clean_scratch();
}

fn explicit_selection() {
    for chained in [false, true] {
        ccid_send(ccid_wire::POWER_ON, &[]);
        ccid_read();
        ccid_apdu(&[0x80, 0x10, 0, 0, 1, 4, 0], 0x6a82);
        ccid_apdu(&[0, 3, 0, 0, 0], 0x6a82);
        ccid_apdu(&[0x90, 0x10, 0, 0, 1, 4], 0x6a82);
        ccid_apdu(SELECT_FIDO, 0x9000);
        // P1=80 permits NFC polling semantics over CCID; optional ISO input chain.
        let mut info = [0x80, 0x10, 0x80, 0, 1, 4, 0];
        if chained {
            info[0] = 0x90;
            ccid_send(ccid_wire::TRANSFER, &info);
            let bytes = ccid_read();
            assert_eq!(bytes.len(), ccid_wire::HEADER + 2);
            sw(&bytes[ccid_wire::HEADER..], 0x9000);
            ccid_send(ccid_wire::TRANSFER, &[0x80, 0x10, 0x80, 0, 0]);
        } else {
            ccid_send(ccid_wire::TRANSFER, &info);
        }
        let mut bytes = ccid_read();
        let mut total = bytes.len() - ccid_wire::HEADER - 2;
        assert!(bytes.len() > ccid_wire::HEADER + 2 && bytes[10] == 0 && bytes[11] & 0xe0 == 0xa0);
        assert_eq!(bytes[bytes.len() - 2], 0x61);
        let mut chunks = 0;
        while bytes[bytes.len() - 2] == 0x61 {
            assert!(chunks < 8);
            chunks += 1;
            ccid_send(ccid_wire::TRANSFER, REST);
            bytes = ccid_read();
            total += bytes.len() - ccid_wire::HEADER - 2;
        }
        sw(&bytes[ccid_wire::HEADER..], 0x9000);
        assert!(total > 256);
    }
}
fn ownership_and_pending() -> u32 {
    let before = lifecycle_irq::operations();
    ccid_apdu(SELECT_ADMIN, 0x9000);
    assert_eq!(lifecycle_irq::operations(), before + 1);
    ccid_apdu(VERIFY, 0x9000);
    advance(IDLE_GAP_MS);
    loops();
    ccid_apdu(QUERY, 0x9000);
    ccid_apdu(PARTIAL_CONFIG, 0x6101);
    advance(IDLE_GAP_MS - 1);
    let before = lifecycle_irq::operations();
    web_send(SELECT_ADMIN);
    assert!(hw(|h| h.halted[1]));
    assert_eq!(lifecycle_irq::operations(), before);
    ccid_apdu(QUERY, 0x9000); // Refused takeover cannot revoke the owner grant.
    advance(IDLE_GAP_MS);
    web_apdu(SELECT_ADMIN, 0x9000);
    web_apdu(QUERY, 0x63c3);
    web_apdu(VERIFY, 0x9000);
    web_apdu(QUERY, 0x9000);
    advance(IDLE_GAP_MS);
    loops();
    ccid_apdu(SELECT_ADMIN, 0x9000);
    ccid_apdu(QUERY, 0x63c3);
    ccid_apdu(VERIFY, 0x9000);
    hid_send(hid_wire::BROADCAST, hid_wire::INIT, NONCE);
    let init = hid_read(hid_wire::BROADCAST, hid_wire::INIT);
    assert_eq!(init.len(), 17);
    assert_eq!(&init[..8], NONCE);
    let cid = u32::from_be_bytes(init[8..12].try_into().unwrap());
    assert!(!matches!(cid, 0 | hid_wire::BROADCAST));
    ccid_apdu(PARTIAL_CONFIG, 0x6101);
    advance(IDLE_GAP_MS - 1);
    echo(cid);
    ccid_apdu(GET_RESPONSE, 0x9000);
    ccid_apdu(QUERY, 0x9000);
    advance(IDLE_GAP_MS);
    getinfo_after_ping(cid);
    assert!(pending(usb_wire::EP_HID));
    let saved = packet(usb_wire::EP_HID);
    web_send(SELECT_ADMIN);
    assert!(hw(|h| h.halted[1]));
    ccid_send(ccid_wire::TRANSFER, SELECT_ADMIN);
    assert!(pending(usb_wire::EP_CCID));
    assert_eq!(packet(usb_wire::EP_HID), saved);
    let before = lifecycle_irq::operations();
    let info = hid_read(cid, hid_wire::CBOR);
    assert!(
        lifecycle_irq::operations() > before,
        "streamed HID response"
    );
    assert!(info.len() > 256 && info[0] == 0);
    let completed_at = now();
    sw(&ccid_read()[ccid_wire::HEADER..], 0x6400);
    assert_eq!(now(), completed_at);
    ccid_apdu(QUERY, 0x9000); // Native HID preserved the retained CCID grant.
    unsafe { usb::deinit() };
    configure();
    loops();
    ccid_send(ccid_wire::POWER_ON, &[]);
    ccid_read();
    ccid_apdu(SELECT_ADMIN, 0x9000);
    ccid_apdu(QUERY, 0x63c3);
    hw(|h| h.now = u64::from(u32::MAX - 1000));
    ccid_apdu(VERIFY, 0x9000);
    ccid_apdu(PARTIAL_CONFIG, 0x6101);
    advance(IDLE_GAP_MS - 1);
    web_send(SELECT_ADMIN);
    assert!(hw(|h| h.halted[1]));
    advance(1);
    web_send(SELECT_ADMIN);
    assert!(hw(|h| h.halted[1]));
    ccid_apdu(GET_RESPONSE, 0x9000);
    web_apdu(SELECT_ADMIN, 0x9000);
    web_apdu(QUERY, 0x63c3);
    advance(IDLE_GAP_MS);
    loops();
    ccid_apdu(SELECT_ADMIN, 0x9000);
    ccid_apdu(VERIFY, 0x9000);
    // A second OUT stays queued while the first CCID IN owns its immutable bytes.
    let first = ccid_request(ccid_wire::TRANSFER, QUERY, next_sequence());
    let next = ccid_request(
        ccid_wire::TRANSFER,
        &[0, 0xfe, 0, 0],
        sequence().wrapping_add(1),
    );
    assert_eq!(out(usb_wire::EP_CCID, &first), 0);
    assert_eq!(out(usb_wire::EP_CCID, &next), 0);
    ccid_poll();
    assert!(pending(usb_wire::EP_CCID));
    let saved = packet(usb_wire::EP_CCID);
    assert_eq!(saved.len(), ccid_wire::HEADER + 2);
    assert_eq!(saved[6], sequence());
    sw(&saved[ccid_wire::HEADER..], 0x9000);
    web_send(SELECT_ADMIN);
    assert!(hw(|h| h.halted[1]));
    assert_eq!(out(usb_wire::EP_CCID, &next), 0);
    assert_eq!(out(usb_wire::EP_CCID, &first), 0);
    ccid_poll();
    assert!(pending(usb_wire::EP_CCID));
    assert_eq!(packet(usb_wire::EP_CCID), saved);
    complete(usb_wire::EP_CCID_IN);
    next_sequence();
    sw(&ccid_read()[ccid_wire::HEADER..], 0x6d00);
    assert!(!pending(usb_wire::EP_CCID));
    cid
}
fn preemption(cid: u32) {
    loops();
    ccid_apdu(QUERY, 0x9000);
    // WebUSB can reserve the idle byte buffer, but an incomplete command must
    // not switch/reset the authenticated CCID context when SETUP aborts RX.
    setup(0x41, 0, 0, 1, 20);
    assert_eq!(out(0, &[0; CONTROL_BYTES]), 0);
    web_poll();
    setup(0xc1, 2, 0, 1, 1);
    assert_eq!(read_control(), [0xff]);
    web_poll();
    ccid_apdu(QUERY, 0x9000);
    let before = now();
    web_apdu(SELECT_ADMIN, 0x9000);
    web_apdu(QUERY, 0x63c3);
    assert_eq!(now(), before);
    advance(IDLE_GAP_MS);
    loops();
    ccid_apdu(SELECT_ADMIN, 0x9000);
    ccid_apdu(VERIFY, 0x9000);
    // No APDU chain remains, but CCID IN still owns the reply until completion.
    let before = now();
    ccid_send(ccid_wire::TRANSFER, QUERY);
    expect_busy_after_ping(cid);
    sw(&ccid_read()[ccid_wire::HEADER..], 0x9000);
    assert_eq!(now(), before);
    advance(IDLE_GAP_MS);
    ccid_apdu(SELECT_ADMIN, 0x9000);
    ccid_apdu(QUERY, 0x9000);
    web_apdu(SELECT_ADMIN, 0x9000);
    web_apdu(VERIFY, 0x9000);
    let before = now();
    loops();
    web_apdu(QUERY, 0x9000);
    ccid_apdu(SELECT_ADMIN, 0x9000);
    ccid_apdu(QUERY, 0x63c3);
    ccid_apdu(VERIFY, 0x9000);
    assert_eq!(now(), before);
    advance(IDLE_GAP_MS);
    web_poll();
    ccid_apdu(QUERY, 0x9000);
    web_apdu(SELECT_ADMIN, 0x9000);
    web_apdu(VERIFY, 0x9000);
    // The APDU is complete in Core, but WebUSB still owns the pending reply.
    web_send(QUERY);
    expect_busy_after_ping(cid);
    setup(0xc1, 1, 0, 1, 256);
    sw(&read_control(), 0x9000);
    // Native execution borrows the WebUSB card context. Its pending HID IN
    // still excludes a new WebUSB command, even though that context survives.
    hid_send(cid, hid_wire::CBOR, &[4]);
    assert!(pending(usb_wire::EP_HID));
    let saved = packet(usb_wire::EP_HID);
    setup(0x41, 0, 0, 1, QUERY.len() as u16);
    web_poll();
    assert!(hw(|h| h.halted[1]));
    assert_eq!(packet(usb_wire::EP_HID), saved);
    let info = hid_read(cid, hid_wire::CBOR);
    assert!(info.len() > 256 && info[0] == 0);
    assert_eq!(unsafe { hid::busy() }, 0);
    web_apdu(QUERY, 0x9000);
    let before = now();
    echo(cid);
    assert_eq!(now(), before);
    advance(IDLE_GAP_MS);
    loops();
    ccid_apdu(SELECT_ADMIN, 0x9000);
    ccid_apdu(QUERY, 0x63c3);
    web_apdu(SELECT_ADMIN, 0x9000);
    web_apdu(VERIFY, 0x9000);
    web_apdu(PARTIAL_CONFIG, 0x6101);
    ccid_send(ccid_wire::TRANSFER, SELECT_ADMIN);
    assert!(pending(usb_wire::EP_CCID));
    advance(IDLE_GAP_MS - 1);
    web_poll(); // Hold has expired, but the pending APDU still owns its source.
    setup(0xc1, 2, 0, 1, 1);
    assert_eq!(read_control(), [0xff]);
    ccid_poll();
    assert!(pending(usb_wire::EP_CCID));
    web_apdu(GET_RESPONSE, 0x9000);
    // Refusal is immediate and latched; it never becomes a queued SELECT
    // after the foreign continuation completes.
    sw(&ccid_read()[ccid_wire::HEADER..], 0x6400);
    ccid_apdu(SELECT_ADMIN, 0x9000);
    ccid_apdu(QUERY, 0x63c3);
    // EP0 retains exclusive ownership until its IN data and status complete.
    web_apdu(SELECT_ADMIN, 0x9000);
    web_send(VERIFY);
    setup(0xc1, 1, 0, 1, 256);
    assert!(pending(0));
    let saved = packet(0);
    ccid_send(ccid_wire::TRANSFER, SELECT_ADMIN);
    assert!(pending(usb_wire::EP_CCID));
    assert!(pending(0));
    assert_eq!(packet(0), saved);
    sw(&read_control(), 0x9000);
    sw(&ccid_read()[ccid_wire::HEADER..], 0x6400);
    ccid_apdu(SELECT_ADMIN, 0x9000);
    ccid_apdu(QUERY, 0x63c3);
    for command in [hid_wire::INIT, hid_wire::CANCEL] {
        web_apdu(SELECT_ADMIN, 0x9000);
        web_apdu(VERIFY, 0x9000);
        hid_send(
            if command == hid_wire::INIT {
                hid_wire::BROADCAST
            } else {
                cid
            },
            command,
            if command == hid_wire::INIT {
                NONCE
            } else {
                &[]
            },
        );
        if command == hid_wire::INIT {
            assert_eq!(hid_read(hid_wire::BROADCAST, command).len(), 17);
        } else {
            assert!(!pending(usb_wire::EP_HID));
        }
        web_apdu(QUERY, 0x9000);
        advance(IDLE_GAP_MS);
        loops();
        web_apdu(QUERY, 0x9000);
    }
}
fn ccid_reservation_and_reply_buffers() {
    const MALFORMED: &[u8] = &[0x00, 0x03, 0x00];

    web_apdu(SELECT_ADMIN, 0x9000);
    web_apdu(VERIFY, 0x9000);
    let request = ccid_request(ccid_wire::TRANSFER, MALFORMED, next_sequence());
    assert_eq!(out(usb_wire::EP_CCID, &request[..ccid_wire::HEADER]), 0);
    ccid_poll();
    // RX owns the transaction until its final commit, not the old WebUSB session.
    web_send(QUERY);
    assert!(hw(|h| h.halted[1]));
    assert_eq!(out(usb_wire::EP_CCID, &request[ccid_wire::HEADER..]), 0);
    ccid_poll();
    assert!(pending(usb_wire::EP_CCID));
    let saved = packet(usb_wire::EP_CCID);
    sw(&saved[ccid_wire::HEADER..], 0x6700);

    // The malformed reply uses CONTROL_RESPONSE. WebUSB can borrow its retained
    // session without changing or waiting for that independent bulk IN lease.
    web_apdu(QUERY, 0x9000);
    assert!(pending(usb_wire::EP_CCID));
    assert_eq!(packet(usb_wire::EP_CCID), saved);
    sw(&ccid_read()[ccid_wire::HEADER..], 0x6700);

    // A valid APDU can commit its own reservation and takes over only now.
    web_apdu(VERIFY, 0x9000);
    let request = ccid_request(ccid_wire::TRANSFER, SELECT_ADMIN, next_sequence());
    assert_eq!(out(usb_wire::EP_CCID, &request[..ccid_wire::HEADER]), 0);
    ccid_poll();
    web_send(SELECT_ADMIN);
    assert!(hw(|h| h.halted[1]));
    assert_eq!(out(usb_wire::EP_CCID, &request[ccid_wire::HEADER..]), 0);
    ccid_poll();
    sw(&ccid_read()[ccid_wire::HEADER..], 0x9000);
    web_apdu(SELECT_ADMIN, 0x9000);
    web_apdu(QUERY, 0x63c3);
}

fn interface_resets(cid: u32) {
    // This fixture enumerates CTAPHID, WebUSB, CCID, then keyboard.
    const HID: u16 = 0;
    const WEB: u16 = 1;
    const CCID: u16 = 2;
    let reset = |interface| {
        setup(
            usb_wire::INTERFACE_OUT,
            usb_wire::SET_INTERFACE,
            0,
            interface,
            0,
        );
        status();
        loops();
    };

    // The submitted CCID packet and its live Core cursor must agree.
    ccid_apdu(SELECT_FIDO, 0x9000);
    ccid_send(ccid_wire::TRANSFER, INFO_SHORT);
    assert!(pending(usb_wire::EP_CCID));
    reset(HID);
    sw(&ccid_read()[ccid_wire::HEADER..], 0x61ff);
    ccid_apdu(GET_RESPONSE, 0x61ff);
    ccid_drain();

    // Header-only requests, timeout and local reset preserve the other owner's grant.
    web_apdu(SELECT_ADMIN, 0x9000);
    web_apdu(VERIFY, 0x9000);
    let partial = ccid_request(ccid_wire::TRANSFER, QUERY, next_sequence());
    assert_eq!(out(usb_wire::EP_CCID, &partial[..ccid_wire::HEADER]), 0);
    ccid_poll();
    reset(CCID);
    web_apdu(QUERY, 0x9000);
    let timed_out = ccid_request(ccid_wire::TRANSFER, QUERY, next_sequence());
    assert_eq!(out(usb_wire::EP_CCID, &timed_out[..ccid_wire::HEADER]), 0);
    ccid_poll();
    advance(IDLE_GAP_MS);
    ccid_poll();
    web_apdu(QUERY, 0x9000);
    reset(CCID);
    reset(WEB);
    web_apdu(SELECT_ADMIN, 0x9000);
    web_apdu(QUERY, 0x63c3);

    // A class reset cannot revoke another applet's grant, whether its
    // card context is suspended or already restored.
    ccid_apdu(SELECT_ADMIN, 0x9000);
    ccid_apdu(VERIFY, 0x9000);
    hid_send(cid, hid_wire::CBOR, &[0x04]);
    reset(HID);
    ccid_apdu(QUERY, 0x9000);
    reset(HID);
    ccid_apdu(QUERY, 0x9000);

    // A staged control has no security-domain handoff. Resetting CCID
    // still revokes its selection without releasing the HID staging lease.
    let first = hid_packet(cid, hid_wire::PING, 193);
    assert_eq!(out(usb_wire::EP_HID, &first), 0);
    hid_poll();
    let held = transport::scratch(|s| (s.owner, s.clears));
    assert_ne!(held.0, 0);
    reset(CCID);
    assert_eq!(transport::scratch(|s| (s.owner, s.clears)), held);
    reset(HID);
    clean_scratch();
    ccid_apdu(SELECT_ADMIN, 0x9000);
    ccid_apdu(QUERY, 0x63c3);

    // A multi-report CTAP response must remain readable after a CCID reset.
    hid_send(cid, hid_wire::CBOR, &[0x04]);
    assert!(pending(usb_wire::EP_HID));
    reset(CCID);
    let info = hid_read(cid, hid_wire::CBOR);
    assert!(info.len() > PACKET_BYTES && info[0] == 0);
}

fn ccid_abort() {
    fn control(seq: u8) {
        setup(
            usb_wire::CLASS_INTERFACE_OUT,
            usb_wire::CCID_ABORT,
            u16::from_le_bytes([0, seq]),
            2,
            0,
        );
        status();
    }
    ccid_send(ccid_wire::POWER_ON, &[]);
    ccid_read();
    // ABORT bSeq pairs the two requests, independent of the affected APDU.
    let seq = sequence().wrapping_add(3);
    control(seq);
    let operations = lifecycle_irq::operations();
    ccid_send(ccid_wire::TRANSFER, SELECT_ADMIN);
    let failed = ccid_read_result(ccid_wire::COMMAND_FAILED, ccid_wire::CMD_ABORTED);
    assert_eq!(failed.len(), ccid_wire::HEADER);
    assert_eq!(lifecycle_irq::operations(), operations);
    ccid_send(ccid_wire::ABORT, &[]);
    ccid_read_result(ccid_wire::COMMAND_FAILED, ccid_wire::CMD_ABORTED);
    ccid_send(ccid_wire::ABORT, &[]);
    assert_eq!(ccid_read()[0], ccid_wire::STATUS);
    ccid_apdu(QUERY, 0x6a82);

    // The asynchronous control pipe can be serviced after the bulk pipe.
    ccid_send(ccid_wire::ABORT, &[]);
    assert!(!pending(usb_wire::EP_CCID));
    control(sequence());
    assert_eq!(ccid_read()[0], ccid_wire::STATUS);

    // If no IN header was posted, do not leave an aborted continuation.
    ccid_apdu(SELECT_FIDO, 0x9000);
    let ep = u16::from(usb_wire::EP_CCID_IN);
    setup(usb_wire::ENDPOINT_OUT, usb_wire::SET_FEATURE, 0, ep, 0);
    status();
    ccid_send(ccid_wire::TRANSFER, INFO_SHORT);
    assert!(!pending(usb_wire::EP_CCID));
    control(sequence().wrapping_add(1));
    setup(usb_wire::ENDPOINT_OUT, usb_wire::CLEAR_FEATURE, 0, ep, 0);
    status();
    ccid_read_result(ccid_wire::COMMAND_FAILED, ccid_wire::CMD_ABORTED);
    ccid_send(ccid_wire::ABORT, &[]);
    assert_eq!(ccid_read()[0], ccid_wire::STATUS);
    ccid_apdu(GET_RESPONSE, 0x6986);

    // A partially sent multi-packet reply retains its IN lease until complete.
    let mut info = INFO_SHORT.to_vec();
    *info.last_mut().unwrap() = PACKET_BYTES as u8;
    ccid_send(ccid_wire::TRANSFER, &info);
    assert_eq!(packet(usb_wire::EP_CCID).len(), PACKET_BYTES);
    control(sequence().wrapping_add(1));
    let bytes = ccid_read();
    assert_eq!(bytes.len(), ccid_wire::HEADER + PACKET_BYTES + 2);
    assert_eq!(bytes[bytes.len() - 2], 0x61);
    ccid_send(ccid_wire::ABORT, &[]);
    assert_eq!(ccid_read()[0], ccid_wire::STATUS);
    ccid_apdu(SELECT_ADMIN, 0x9000);
}

fn reply_deadlines() {
    use canokey_core::runtime::usb::REPLY_TIMEOUT_MS;
    // A status poll cannot keep an unread response or its PIN grant alive.
    web_apdu(SELECT_ADMIN, 0x9000);
    web_send(VERIFY);
    advance(REPLY_TIMEOUT_MS - 1);
    setup(0xc1, 2, 0, 1, 1);
    assert_eq!(read_control(), [0x00]);
    advance(1);
    web_poll();
    setup(0xc1, 1, 0, 1, 256);
    assert!(hw(|h| h.halted[1]));
    web_apdu(SELECT_ADMIN, 0x9000);
    web_apdu(QUERY, 0x63c3);

    // A stalled EP0 IN is closed before the shared buffer can be reused.
    web_send(VERIFY);
    setup(0xc1, 1, 0, 1, 256);
    assert!(pending(0));
    advance(REPLY_TIMEOUT_MS);
    web_poll();
    assert!(!pending(0) && hw(|h| h.halted[1]));
    ccid_apdu(SELECT_ADMIN, 0x9000);

    // Completion before timeout service wins even at the deadline.
    ccid_send(ccid_wire::TRANSFER, VERIFY);
    advance(REPLY_TIMEOUT_MS);
    complete(usb_wire::EP_CCID_IN);
    ccid_poll();
    ccid_apdu(QUERY, 0x9000);

    ccid_send(ccid_wire::TRANSFER, PARTIAL_CONFIG);
    advance(REPLY_TIMEOUT_MS - 1);
    ccid_poll();
    assert!(pending(usb_wire::EP_CCID));
    advance(1);
    ccid_poll();
    assert!(!pending(usb_wire::EP_CCID));
    assert!(hw(|h| h.halted[ix(usb_wire::EP_CCID_IN)]));
    setup(
        usb_wire::ENDPOINT_OUT,
        usb_wire::CLEAR_FEATURE,
        0,
        u16::from(usb_wire::EP_CCID_IN),
        0,
    );
    status();
    ccid_apdu(GET_RESPONSE, 0x6986);
    ccid_apdu(SELECT_ADMIN, 0x9000);
    ccid_apdu(QUERY, 0x63c3);
}

fn applet_streams(cid: u32) {
    ccid_apdu(SELECT_FIDO, 0x9000);
    ccid_apdu(INFO_SHORT, 0x61ff);
    expect_busy_after_ping(cid);
    let before = now();
    web_send(GET_RESPONSE);
    assert!(hw(|h| h.halted[1]));
    assert_eq!(now(), before);
    ccid_drain();
    web_apdu(GET_RESPONSE, 0x6986);
    ccid_apdu(SELECT_FIDO, 0x9000);
    ccid_apdu(GET_RESPONSE, 0x6986);
    #[cfg(feature = "openpgp")]
    {
        // OpenPGP selection, PW3/PW1 and a three-byte certificate file source.
        const SELECT: &[u8] = &[0, 0xa4, 4, 0, 6, 0xd2, 0x76, 0, 1, 0x24, 1];
        const VERIFY_PW3: &[u8] = b"\x00\x20\x00\x83\x0812345678";
        const PUT_CERT: &[u8] = b"\x00\xda\x7f\x21\x03abc";
        const READ_CERT: &[u8] = &[0, 0xca, 0x7f, 0x21, 1];
        const VERIFY_PW1: &[u8] = b"\x00\x20\x00\x81\x06123456";
        const QUERY_PW1: &[u8] = &[0, 0x20, 0, 0x81];
        ccid_apdu(SELECT, 0x9000);
        ccid_apdu(VERIFY_PW3, 0x9000);
        ccid_apdu(PUT_CERT, 0x9000);
        ccid_apdu(READ_CERT, 0x6102);
        let before = now();
        web_send(GET_RESPONSE);
        assert!(hw(|h| h.halted[1]));
        advance(IDLE_GAP_MS);
        web_send(GET_RESPONSE);
        assert!(hw(|h| h.halted[1]));
        assert_eq!(now(), before.wrapping_add(IDLE_GAP_MS));
        ccid_drain();
        web_apdu(GET_RESPONSE, 0x6986);
        ccid_apdu(SELECT, 0x9000);
        ccid_apdu(GET_RESPONSE, 0x6986);
        ccid_apdu(&[0, 0x20, 0, 0x83], 0x63c3);
        ccid_apdu(VERIFY_PW1, 0x9000);
        advance(IDLE_GAP_MS + 1);
        loops();
        ccid_apdu(SELECT, 0x9000);
        ccid_apdu(QUERY_PW1, 0x9000);
        advance(IDLE_GAP_MS + 1);
        web_apdu(SELECT_ADMIN, 0x9000);
        ccid_apdu(SELECT, 0x9000);
        ccid_apdu(QUERY_PW1, 0x63c3);
    }
    #[cfg(feature = "piv")]
    {
        // Opaque PivObject0 (5FC105); object data is TLV 53 length 1 value 07.
        transport::records(|s| s.replace(Record::PivObject0, &[0x53, 1, 7]).unwrap());
        const SELECT: &[u8] = &[0, 0xa4, 4, 0, 11, 0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 1, 0];
        const RID: &[u8] = &[0, 0xa4, 4, 0, 5, 0xa0, 0, 0, 3, 8];
        const VERIFY_PIN: &[u8] = b"\x00\x20\x00\x80\x08123456\xff\xff";
        const QUERY_PIN: &[u8] = &[0, 0x20, 0, 0x80];
        const READ_OBJECT: &[u8] = &[0, 0xcb, 0x3f, 0xff, 5, 0x5c, 3, 0x5f, 0xc1, 5, 1];
        const DISCOVERY: &[u8] = &[0, 0xcb, 0x3f, 0xff, 3, 0x5c, 1, 0x7e, 1];
        // ISO 7816 extended case 2 (Le=1) is rejected by CCID before core
        // dispatch. Valid short GET VERSION with P1=1 instead fails in PIV.
        const EXTENDED_VERSION: &[u8] = b"\x00\xfd\x00\x00\x00\x00\x01";
        const INVALID_VERSION: &[u8] = b"\x00\xfd\x01\x00\x00";
        const SUCCESS: u16 = 0x9000;
        const WRONG_LENGTH: u16 = 0x6700;
        const WRONG_P1P2: u16 = 0x6a86;
        const NO_PENDING_RESPONSE: u16 = 0x6986;
        const OBJECT_REMAINDER: &[u8] = &[0x01, 0x07, 0x90, 0x00];
        // GENERAL AUTHENTICATE management witness template (7C 02 80 00),
        // split between its outer header and empty witness selector.
        const AUTH_PREFIX: &[u8] = b"\x10\x87\x0a\x9b\x02\x7c\x02";
        const AUTH_SUFFIX: &[u8] = b"\x00\x87\x0a\x9b\x02\x80\x00\x00";
        const AUTH_WITNESS: &[u8] = b"\x00\x87\x0a\x9b\x04\x7c\x02\x80\x00\x00";
        ccid_apdu(SELECT, SUCCESS);
        ccid_apdu(READ_OBJECT, 0x6102);
        ccid_apdu(EXTENDED_VERSION, WRONG_LENGTH);
        ccid_send(ccid_wire::TRANSFER, REST);
        assert_eq!(&ccid_read()[ccid_wire::HEADER..], OBJECT_REMAINDER);
        ccid_apdu(READ_OBJECT, 0x6102);
        ccid_apdu(INVALID_VERSION, WRONG_P1P2);
        ccid_apdu(REST, NO_PENDING_RESPONSE);
        ccid_apdu(READ_OBJECT, 0x6102);
        ccid_send(ccid_wire::TRANSFER, REST);
        assert_eq!(&ccid_read()[ccid_wire::HEADER..], OBJECT_REMAINDER);
        // The same boundary applies to an accepted command prefix. Outer
        // rejection preserves it; core failure must allow a fresh full command.
        ccid_apdu(AUTH_PREFIX, SUCCESS);
        ccid_apdu(EXTENDED_VERSION, WRONG_LENGTH);
        ccid_apdu(AUTH_SUFFIX, SUCCESS);
        ccid_apdu(AUTH_PREFIX, SUCCESS);
        ccid_apdu(INVALID_VERSION, WRONG_P1P2);
        ccid_apdu(AUTH_WITNESS, SUCCESS);
        ccid_apdu(AUTH_PREFIX, SUCCESS);
        expect_busy_after_ping(cid);
        ccid_apdu(AUTH_SUFFIX, SUCCESS);
        ccid_apdu(SELECT, 0x9000);
        ccid_apdu(VERIFY_PIN, 0x9000);
        ccid_apdu(SELECT, 0x9000);
        ccid_apdu(QUERY_PIN, 0x9000);
        ccid_apdu(RID, 0x9000);
        ccid_apdu(QUERY_PIN, 0x9000);
        ccid_apdu(SELECT_ADMIN, 0x9000);
        ccid_apdu(SELECT, 0x9000);
        ccid_apdu(QUERY_PIN, 0x63c3);
        ccid_apdu(SELECT, 0x9000);
        ccid_apdu(DISCOVERY, 0x6113);
        web_send(SELECT_ADMIN);
        assert!(hw(|h| h.halted[1]));
        ccid_apdu(REST, 0x9000);
        ccid_apdu(READ_OBJECT, 0x6102);
        let before = now();
        web_send(GET_RESPONSE);
        assert!(hw(|h| h.halted[1]));
        advance(IDLE_GAP_MS);
        web_send(GET_RESPONSE);
        assert!(hw(|h| h.halted[1]));
        assert_eq!(now(), before.wrapping_add(IDLE_GAP_MS));
        ccid_drain();
        web_apdu(GET_RESPONSE, 0x6986);
        ccid_apdu(SELECT, 0x9000);
        ccid_apdu(GET_RESPONSE, 0x6986);
    }
}
fn power_and_irq(cid: u32) {
    for command in [ccid_wire::POWER_ON, ccid_wire::POWER_OFF] {
        web_apdu(SELECT_ADMIN, 0x9000);
        web_apdu(VERIFY, 0x9000);
        let before = now();
        ccid_send(command, &[]);
        let bytes = ccid_read_state(u8::from(command == ccid_wire::POWER_OFF));
        assert_eq!(now(), before);
        if command == ccid_wire::POWER_ON {
            assert!(bytes.len() > ccid_wire::HEADER);
            assert_eq!(bytes[0], ccid_wire::DATA);
        } else {
            assert_eq!(
                (bytes.len(), bytes[0]),
                (ccid_wire::HEADER, ccid_wire::STATUS)
            );
            ccid_send(ccid_wire::POWER_ON, &[]);
            ccid_read();
        }
        ccid_apdu(SELECT_ADMIN, 0x9000);
        ccid_apdu(QUERY, 0x63c3);
        ccid_apdu(VERIFY, 0x9000);
        advance(IDLE_GAP_MS);
        web_poll();
        ccid_apdu(QUERY, 0x9000);
    }
    web_apdu(SELECT_ADMIN, 0x9000);
    web_apdu(VERIFY, 0x9000);
    web_apdu(PARTIAL_CONFIG, 0x6101);
    ccid_send(ccid_wire::POWER_ON, &[]);
    assert!(pending(usb_wire::EP_CCID));
    advance(IDLE_GAP_MS - 1);
    web_poll(); // Hold has expired, but the pending APDU still owns its source.
    setup(0xc1, 2, 0, 1, 1);
    assert_eq!(read_control(), [0xff]);
    ccid_poll();
    assert!(pending(usb_wire::EP_CCID));
    web_apdu(GET_RESPONSE, 0x9000);
    let bytes = ccid_read_result(ccid_wire::COMMAND_FAILED, ccid_wire::SLOT_BUSY);
    assert_eq!(
        (bytes[0], bytes.len()),
        (ccid_wire::DATA, ccid_wire::HEADER)
    );
    ccid_send(ccid_wire::POWER_ON, &[]);
    ccid_read();
    ccid_apdu(SELECT_ADMIN, 0x9000);
    ccid_apdu(QUERY, 0x63c3);
    ccid_apdu(SELECT_FIDO, 0x9000);
    ccid_send(ccid_wire::TRANSFER, INFO_SHORT);
    assert!(pending(usb_wire::EP_CCID));
    let saved = packet(usb_wire::EP_CCID);
    echo(cid);
    assert!(pending(usb_wire::EP_CCID));
    assert_eq!(packet(usb_wire::EP_CCID), saved);
    sw(&ccid_read()[ccid_wire::HEADER..], 0x61ff);
    let before = now();
    echo(cid);
    assert_eq!(now(), before);
    advance(IDLE_GAP_MS);
    ccid_drain();
    echo(cid);
    ccid_apdu(GET_RESPONSE, 0x6986);
    // Sweep IRQ publication over every unlocked boundary reached by CCID poll.
    let mut exercised = 0;
    for boundary in 1..=8 {
        echo(cid);
        let injected = ccid_request(ccid_wire::TRANSFER, SELECT_ADMIN, next_sequence());
        hw(|h| {
            h.injected = injected;
            h.inject_after_unlock = boundary;
            h.masked = 0;
        });
        ccid_poll();
        hw(|h| h.masked = 1);
        if hw(|h| h.inject_after_unlock != 0) {
            hw(|h| h.inject_after_unlock = 0);
            advance(IDLE_GAP_MS);
            break;
        }
        exercised += 1;
        transport::scratch(|s| assert_eq!(s.owner, 0));
        // No idle grace: admission may happen in this poll or the next one.
        sw(&ccid_read()[ccid_wire::HEADER..], 0x9000);
    }
    assert!(exercised > 0);
}
fn staging_and_presence(cid: u32) {
    use canokey_ffi::entry::Staging;
    use canokey_platform_api::{CIU_PKE_STAGING_BYTES, PKE_LEASE_CTAP};
    use canokey_test_card::transport::Scratch;
    let fragmented = hid_packet(cid, hid_wire::PING, 193);
    for command in [
        ccid_wire::POWER_OFF,
        ccid_wire::POWER_ON,
        ccid_wire::SLOT_STATUS,
    ] {
        ccid_apdu(SELECT_ADMIN, 0x9000);
        ccid_apdu(VERIFY, 0x9000);
        assert_eq!(out(usb_wire::EP_HID, &fragmented), 0);
        hid_poll();
        let held = transport::scratch(|s| {
            assert_eq!(s.owner, PKE_LEASE_CTAP);
            (s.owner, s.attempts, s.clears)
        });
        let mut staged = [0; CIU_PKE_STAGING_BYTES];
        assert!(Scratch::read(0, &mut staged));
        ccid_send(command, &[]);
        assert!(pending(usb_wire::EP_CCID));
        assert_eq!(
            transport::scratch(|s| (s.owner, s.attempts, s.clears)),
            held
        );
        let mut after = [0; CIU_PKE_STAGING_BYTES];
        assert!(Scratch::read(0, &mut after));
        assert_eq!(staged, after);
        hid_send(cid, hid_wire::INIT, NONCE);
        let init = hid_read(cid, hid_wire::INIT);
        assert_eq!(init.len(), 17);
        assert_eq!(&init[..8], NONCE);
        clean_scratch();
        let bytes = if command == ccid_wire::SLOT_STATUS {
            ccid_read()
        } else {
            ccid_read_result(ccid_wire::COMMAND_FAILED, ccid_wire::SLOT_BUSY)
        };
        assert_eq!(
            bytes[0],
            if command == ccid_wire::POWER_ON {
                ccid_wire::DATA
            } else {
                ccid_wire::STATUS
            }
        );
        assert_eq!(bytes.len(), ccid_wire::HEADER);
        ccid_apdu(QUERY, 0x9000);
        advance(IDLE_GAP_MS);
    }
    assert_eq!(out(usb_wire::EP_HID, &fragmented), 0);
    hid_poll();
    transport::scratch(|s| assert_ne!(s.owner, 0));
    ccid_send(ccid_wire::TRANSFER, SELECT_ADMIN);
    assert!(pending(usb_wire::EP_CCID));
    transport::scratch(|s| assert_ne!(s.owner, 0));
    hid_send(cid, hid_wire::INIT, NONCE);
    let init = hid_read(cid, hid_wire::INIT);
    assert_eq!(init.len(), 17);
    assert_eq!(&init[..8], NONCE);
    clean_scratch();
    advance(IDLE_GAP_MS);
    sw(&ccid_read()[ccid_wire::HEADER..], 0x6400);
    ccid_apdu(QUERY, 0x9000);
    // clientPIN protocol 1 key-agreement request with a 700-byte unknown bstr.
    // Parsing staged bytes must finish before key-agreement crypto reuses PKE.
    let mut pin = vec![6, 0xa3, 1, 1, 2, 2, 0x18, 0x7f, 0x59, 2, 0xbc];
    pin.extend([0xa5; 700]);
    ccid_apdu(VERIFY, 0x9000);
    // A normal host completes the processing keepalive while Core is still
    // executing. Request staging must be released before servicing this IRQ.
    transport::device_hooks(elapsed, || {
        clean_scratch();
        let live = progress();
        if pending(usb_wire::EP_HID) {
            let report = packet(usb_wire::EP_HID);
            assert_eq!(report[4], hid_wire::KEEPALIVE);
            assert_eq!(report[7], hid_wire::STATUS_PROCESSING);
            complete(usb_wire::EP_HID_IN);
        }
        live
    });
    hid_send(cid, hid_wire::CBOR, &pin);
    transport::device_hooks(elapsed, progress);
    let bytes = hid_read(cid, hid_wire::CBOR);
    assert!(bytes.len() > 64 && bytes[0] == 0);
    clean_scratch();
    advance(IDLE_GAP_MS);
    ccid_apdu(SELECT_ADMIN, 0x9000);
    ccid_apdu(QUERY, 0x9000);
    // Oversized CCID envelopes drain without borrowing PKE or parsing the body.
    let mut extended = vec![0x80, 0x10, 0x80, 0, 0];
    extended.extend_from_slice(&(pin.len() as u16).to_be_bytes());
    extended.extend_from_slice(&pin);
    extended.extend_from_slice(&[0, 0]);
    ccid_apdu(SELECT_FIDO, 0x9000);
    let leases = transport::scratch(|s| s.leases);
    ccid_send(ccid_wire::TRANSFER, &extended);
    assert_eq!(
        ccid_read_result(0x40, ccid_wire::BAD_LENGTH).len(),
        ccid_wire::HEADER
    );
    assert_eq!(transport::scratch(|s| s.leases), leases);
    clean_scratch();
    let partial = ccid_request(ccid_wire::TRANSFER, &extended, next_sequence());
    assert_eq!(out(usb_wire::EP_CCID, &partial[..PACKET_BYTES]), 0);
    ccid_poll();
    advance(IDLE_GAP_MS);
    ccid_poll();
    assert!(!pending(usb_wire::EP_CCID));
    clean_scratch();
    for part in partial[PACKET_BYTES..].chunks(PACKET_BYTES) {
        assert_eq!(out(usb_wire::EP_CCID, part), 0);
        ccid_poll();
    }
    assert_eq!(
        ccid_read_result(0x40, ccid_wire::BAD_LENGTH).len(),
        ccid_wire::HEADER
    );
    assert_eq!(transport::scratch(|s| s.leases), leases);
    // Bounded extended rejection must not abandon an already accepted chain.
    ccid_apdu(&[0x90, 0x10, 0, 0, 1, 4], 0x9000);
    ccid_apdu(&[0x80, 0x10, 0, 0, 0, 0, 1, 4], 0x6700);
    ccid_send(ccid_wire::TRANSFER, &[0x80, 0x10, 0, 0, 0]);
    let response = ccid_read();
    assert_eq!(response[ccid_wire::HEADER], 0);
    assert_eq!(response[response.len() - 2], 0x61);
    ccid_drain();
    // Lifecycle reset can abort a refused partial RX without leaving scratch.
    let partial = ccid_request(ccid_wire::TRANSFER, &extended, next_sequence());
    assert_eq!(out(usb_wire::EP_CCID, &partial[..PACKET_BYTES]), 0);
    ccid_poll();
    setup(0, usb_wire::SET_CONFIGURATION, 0, 0, 0);
    status();
    loops();
    clean_scratch();
    setup(0, usb_wire::SET_CONFIGURATION, 1, 0, 0);
    status();
    loops();
    ccid_send(ccid_wire::POWER_ON, &[]);
    ccid_read();
    ccid_apdu(SELECT_FIDO, 0x9000);
    ccid_send(ccid_wire::TRANSFER, &extended);
    assert_eq!(
        ccid_read_result(0x40, ccid_wire::BAD_LENGTH).len(),
        ccid_wire::HEADER
    );
    clean_scratch();
    advance(IDLE_GAP_MS);
    hw(|h| {
        h.presence_cid = cid;
        h.presence_stage = 1;
    });
    hid_send(cid, hid_wire::CBOR, &[0x0b]);
    assert_eq!(hw(|h| h.presence_stage), 0);
    assert_eq!(hid_read(cid, hid_wire::CBOR), [0x2d]);
    hw(|h| h.sequence = 0x39);
    let bytes = ccid_read();
    assert!(bytes.len() > ccid_wire::HEADER);
    assert_eq!(bytes[0], ccid_wire::DATA);
}
