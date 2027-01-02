// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::callback_provider::CallbackProvider;
use crate::entry::engine::Foreground;
use crate::transport::webusb::{allows_hid, block_competitor, commit_ccid, poll};
use canokey_core::runtime::webusb::{
    RESPONSE_LIMIT, STATUS_HOLD, STATUS_IDLE, STATUS_PROCESSING, STATUS_RESPONSE,
};

#[derive(Default)]
struct Policy {
    ccid_idle: bool,
    hid_busy: bool,
    reset_during_exchange: bool,
    exchange_error: bool,
    resets: usize,
    exchanges: usize,
    preemptable: bool,
    input: std::vec::Vec<u8>,
}
fn policy<T>(run: impl FnOnce(&mut Policy) -> T) -> T {
    std::thread_local! {
        static POLICY: RefCell<Policy> = RefCell::new(Policy {
            ccid_idle: true,
            ..Policy::default()
        });
    }
    POLICY.with_borrow_mut(run)
}
pub(crate) unsafe fn ck_ccid_idle() -> u8 {
    // Production admission can take a nested controller snapshot.
    controller(|c| assert_ne!(c.masked, 0));
    // SAFETY: WebUSB dropped its mailbox borrow and retains the USB mask.
    let _ = unsafe { ck_usb_tx_idle(EP_CCID_IN) };
    u8::from(policy(|p| p.ccid_idle))
}
#[cfg(feature = "usb-hid")]
pub(crate) unsafe fn ck_hid_busy() -> u8 {
    u8::from(policy(|p| p.hid_busy))
}
pub(crate) unsafe fn can_preempt() -> bool {
    policy(|p| p.preemptable)
}
pub(crate) fn ck_core_reset() {
    policy(|p| p.resets += 1);
}
pub(crate) fn web_begin(_length: usize) {
    controller(|c| assert_eq!(c.masked, 0));
    policy(|p| p.input.clear());
}
pub(crate) fn web_feed(bytes: &[u8]) {
    policy(|p| p.input.extend_from_slice(bytes));
}
pub(crate) unsafe fn web_finish(owner: u8, out: &mut [u8]) -> Option<usize> {
    let input = policy(|p| p.input.clone());
    let length = input.len();
    assert_eq!(owner, canokey_core::runtime::owners::OWNER_WEBUSB);
    assert_eq!(out.len(), RESPONSE_LIMIT);
    assert!(matches!(length, 5 | 261 | 288));
    let input = input.as_slice();
    if length == SELECT.len() {
        assert_eq!(input, &SELECT);
    } else {
        // The 261-byte transport case is a valid short Case4S APDU, not
        // arbitrary bytes that bypass production envelope validation.
        let header = [0x80, 0x10, 0, 0, 255];
        for (i, byte) in input.iter().enumerate() {
            // Fixture payloads repeat the byte pattern every 256 bytes.
            #[allow(clippy::cast_possible_truncation)]
            let pattern = i as u8;
            assert_eq!(
                *byte,
                if length == 261 && i < header.len() {
                    header[i]
                } else {
                    pattern
                }
            );
        }
    }
    policy(|p| p.exchanges += 1);
    // EP0 status/progress while execution owns shared storage must leave it intact.
    usb_locked(|| {
        let mut bytes = [0; 256];
        setup(VENDOR_INTERFACE_IN, 2, 0, u16::from(INTERFACES.hid), 1);
        assert_eq!(read_control(&mut bytes), 1);
        assert_eq!(bytes[0], STATUS_PROCESSING);
    });
    #[cfg(feature = "usb-hid")]
    let before = controller(|c| c.foreign_progress);
    // SAFETY: The transport fixture serializes this call and owns the fake controller state.
    assert_eq!(unsafe { ck_transport_progress() }, 1);
    #[cfg(feature = "usb-hid")]
    controller(|c| assert_eq!(c.foreign_progress, before + 1));
    if policy(|p| p.reset_during_exchange) {
        // SAFETY: The transport fixture serializes this call and owns the fake controller state.
        usb_locked(|| unsafe { enter(Bus::reset) });
        // SAFETY: The transport fixture serializes this call and owns the fake controller state.
        assert_eq!(unsafe { ck_transport_progress() }, 0);
    }
    if policy(|p| p.exchange_error) {
        return None;
    }
    for (i, byte) in out[..256].iter_mut().enumerate() {
        // This slice contains exactly one cycle of the byte pattern.
        *byte = u8::try_from(i).unwrap();
    }
    out[256..258].copy_from_slice(&[0x90, 0]);
    Some(RESPONSE_LIMIT)
}

fn queue_packet(bytes: &[u8]) {
    assert!((1..=EP0_PACKET_BYTES).contains(&bytes.len()));
    // SAFETY: EP0 copies this bounded packet synchronously under the fixture's mask.
    let held = unsafe { ck_usb_out(0, bytes.as_ptr(), u16::try_from(bytes.len()).unwrap()) };
    assert_eq!(held, 0);
}

fn begin_command(interface: u16, bytes: &[u8]) {
    setup(
        VENDOR_INTERFACE_OUT,
        0,
        0,
        interface,
        u16::try_from(bytes.len()).unwrap(),
    );
}

fn send_command(interface: u16, bytes: &[u8]) {
    begin_command(interface, bytes);
    for packet in bytes.chunks(EP0_PACKET_BYTES) {
        queue_packet(packet);
        // Leave the fixture's simulated IRQ context during foreground work.
        let irq = controller(|c| core::mem::replace(&mut c.masked, 0));
        // SAFETY: The IRQ has returned and the serialized foreground owns the mailbox.
        unsafe { poll::<CallbackProvider>() };
        controller(|c| assert_eq!(core::mem::replace(&mut c.masked, irq), 0));
    }
}

pub(super) fn scenario() {
    let mut bytes = [0; 256];
    let interface = u16::from(INTERFACES.hid);
    for reset in [false, true] {
        if reset {
            bus_reset();
            setup(DEVICE_OUT, SET_ADDRESS, u16::from(ADDRESS), 0, 0);
            status();
        } else {
            setup(DEVICE_OUT, SET_CONFIGURATION, 0, 0, 0);
            status();
        }
        setup(DEVICE_OUT, SET_CONFIGURATION, 1, 0, 0);
        status();
        controller(|c| assert!(!c.ready));
        let exchanges = policy(|p| p.exchanges);
        // SAFETY: Only the serialized fixture can inspect or service the pending reset.
        unsafe {
            let blocked = block_competitor();
            setup(
                VENDOR_INTERFACE_OUT,
                0,
                0,
                interface,
                u16::try_from(SELECT.len()).unwrap(),
            );
            controller(|c| assert!(c.halted[0] && c.halted[1]));
            assert_eq!(block_competitor(), blocked);
            setup(VENDOR_INTERFACE_IN, 2, 0, interface, 1);
            assert_eq!(read_control(&mut bytes), 1);
            assert_eq!(bytes[0], STATUS_IDLE);
            setup(DEVICE_IN, GET_CONFIGURATION, 0, 0, 1);
            assert_eq!(read_control(&mut bytes), 1);
            assert_eq!(bytes[0], 1);
            poll::<CallbackProvider>();
            policy(|p| assert_eq!(p.exchanges, exchanges));
            assert!(!block_competitor());
        }
        assert!(service_complete(service_generation()));
        controller(|c| assert!(c.ready));
    }
    // BOS, WebUSB URL index 1 and Microsoft OS 2.0 descriptor set.
    setup(DEVICE_IN, GET_DESCRIPTOR, 0x0f00, 0, 255);
    assert_eq!(read_control(&mut bytes), 57);
    assert_eq!(bytes[1], 15);
    setup(0xc0, 1, 1, 2, 255);
    assert_eq!(read_control(&mut bytes), 23);
    assert_eq!(&bytes[3..23], b"console.canokeys.org");
    setup(0xc0, 2, 0, 7, 255);
    assert_eq!(read_control(&mut bytes), 178);
    assert_eq!(u16::from(bytes[22]), interface);
    // SAFETY: The fixture owns both interfaces across this reset.
    unsafe {
        let epoch = ck_ccid_io_generation();
        setup(INTERFACE_OUT, SET_INTERFACE, 0, interface, 0);
        status();
        assert_eq!(ck_ccid_io_generation(), epoch);
        poll::<CallbackProvider>();
    }
    for hid_busy in [false, true] {
        policy(|p| p.ccid_idle = hid_busy);
        policy(|p| p.hid_busy = hid_busy);
        if hid_busy && !INTERFACES.hid {
            continue;
        }
        let before = policy(|p| p.resets);
        begin_command(interface, &SELECT);
        queue_packet(&SELECT);
        // SAFETY: The serialized poll consumes the submitted packet before inspection.
        unsafe {
            assert!(block_competitor());
            poll::<CallbackProvider>();
            assert!(!block_competitor());
            controller(|c| assert!(c.halted[1]));
            crate::transport::webusb::assert_packet_erased();
        }
        policy(|p| assert_eq!(p.resets, before));
        policy(|p| assert_eq!(p.exchanges, 0));
    }
    policy(|p| {
        p.ccid_idle = true;
        p.hid_busy = false;
    });
    // A superseding SETUP cancels an admitted, partially copied command.
    let fragment = [0xA5; EP0_PACKET_BYTES];
    let shared = crate::transport::ccid::response_buffer().cast::<u8>();
    setup(VENDOR_INTERFACE_OUT, 0, 0, interface, 32);
    queue_packet(&fragment);
    // SAFETY: The fixture owns the shared bytes between polls and holds no slice across a new SETUP.
    unsafe {
        poll::<CallbackProvider>();
        assert_eq!(
            core::slice::from_raw_parts(shared, fragment.len()),
            &fragment
        );
        setup(VENDOR_INTERFACE_IN, 2, 0, interface, 1);
        assert_eq!(read_control(&mut bytes), 1);
        poll::<CallbackProvider>();
        assert_eq!(
            core::slice::from_raw_parts(shared, fragment.len()),
            &[0; EP0_PACKET_BYTES]
        );
        assert!(!block_competitor());
        // An incomplete OUT transfer stalls EP0 without dispatching an APDU.
        let select_bytes = u16::try_from(SELECT.len()).unwrap();
        let resets = policy(|p| p.resets);
        setup(VENDOR_INTERFACE_OUT, 0, 0, interface, select_bytes + 1);
        queue_packet(&SELECT);
        poll::<CallbackProvider>();
        controller(|c| assert!(c.halted[0] && c.halted[1]));
        policy(|p| assert_eq!(p.exchanges, 0));
        poll::<CallbackProvider>();
        policy(|p| assert_eq!(p.resets, resets));
        assert!(!block_competitor());
    }
    // A malformed first command reserves bytes but never selects a card.
    // Supersede the next OUT setup before the foreground services its FIFO.
    let resets = policy(|p| p.resets);
    send_command(interface, &[0x00]);
    setup(VENDOR_INTERFACE_IN, 1, 0, interface, 2);
    assert_eq!(read_control(&mut bytes), 2);
    assert_eq!(&bytes[..2], &[0x67, 0]);
    begin_command(interface, &SELECT);
    setup(VENDOR_INTERFACE_IN, 2, 0, interface, 1);
    assert_eq!(read_control(&mut bytes), 1);
    // SAFETY: The serialized fixture hands the shared reply to CCID. Only
    // the controller reads it from submission through the final completion.
    unsafe {
        Foreground::<CallbackProvider>::enter(|mut turn| {
            assert!(commit_ccid(ck_ccid_io_generation(), &mut turn));
        });
        assert_eq!(shared.read(), 0);
        shared.write_bytes(0x5a, DATA_PACKET_BYTES + 1);
        assert_eq!(
            ck_usb_submit(
                EP_CCID_IN,
                shared,
                u16::try_from(DATA_PACKET_BYTES + 1).unwrap(),
                0
            ),
            1
        );
        crate::transport::webusb::service_reset::<CallbackProvider>();
        complete(EP_CCID_IN);
        controller(|c| assert_eq!(c.packets[3][0], 0x5a));
        complete(EP_CCID_IN);
        crate::transport::ccid::wipe_shared();
    }
    policy(|p| assert_eq!(p.resets, resets));

    // A rejected OUT status packet must not dispatch the queued APDU.
    controller(|c| c.fail = true);
    send_command(interface, &SELECT);
    policy(|p| {
        assert_eq!(p.exchanges, 0);
        assert_eq!(p.resets, resets);
    });
    controller(|c| assert!(c.halted[0] && c.halted[1]));
    send_command(interface, &SELECT);
    policy(|p| assert_eq!(p.exchanges, 1));
    setup(VENDOR_INTERFACE_IN, 2, 0, interface, 1);
    assert_eq!(read_control(&mut bytes), 1);
    assert_eq!(bytes[0], 0);
    setup(VENDOR_INTERFACE_IN, 1, 0, interface, 256);
    assert_eq!(read_control(&mut bytes), 256);
    for (i, byte) in bytes.iter().enumerate() {
        // This reply holds exactly one cycle of the byte pattern.
        assert_eq!(*byte, u8::try_from(i).unwrap());
    }
    setup(VENDOR_INTERFACE_IN, 2, 0, interface, 1);
    assert_eq!(read_control(&mut bytes), 1);
    assert_eq!(bytes[0], STATUS_HOLD);
    #[cfg(feature = "usb-keyboard")]
    assert!(!crate::transport::webusb::blocks_keyboard());
    let before = policy(|p| p.resets);
    // A CCID-only reset between foreground admission and commit revokes
    // the old command without revoking the completed WebUSB selection.
    let stale = ck_ccid_io_generation();
    setup(
        INTERFACE_OUT,
        SET_INTERFACE,
        0,
        u16::from(INTERFACES.ccid()),
        0,
    );
    status();
    assert_ne!(stale, ck_ccid_io_generation());
    // SAFETY: The fixture serializes preemption and the subsequent timeout poll.
    unsafe {
        Foreground::<CallbackProvider>::enter(|mut turn| {
            assert!(!commit_ccid(ck_ccid_io_generation(), &mut turn));
            policy(|p| p.preemptable = true);
            assert!(!commit_ccid(stale, &mut turn));
            assert!(allows_hid());
            assert!(block_competitor());
            policy(|p| assert_eq!(p.resets, before));
            assert!(commit_ccid(ck_ccid_io_generation(), &mut turn));
            // Takeover must erase the full reply, including the unfetched tail.
            assert!(
                core::slice::from_raw_parts(shared, RESPONSE_LIMIT)
                    .iter()
                    .all(|&byte| byte == 0)
            );
            // The previously released session must not be reset twice.
            assert!(commit_ccid(ck_ccid_io_generation(), &mut turn));
            policy(|p| assert_eq!(p.resets, before + 1));
            assert!(!block_competitor());
        });
        controller(|c| c.now += 2000);
        poll::<CallbackProvider>();
    }
    policy(|p| {
        assert_eq!(p.resets, before + 1);
        p.preemptable = false;
    });
    setup(VENDOR_INTERFACE_IN, 2, 0, interface, 1);
    assert_eq!(read_control(&mut bytes), 1);
    assert_eq!(bytes[0], STATUS_IDLE);
    // Continue the repeating byte pattern across the 256-byte boundary.
    let mut long: [u8; 261] = core::array::from_fn(|i| i.to_le_bytes()[0]);
    long[..5].copy_from_slice(&[0x80, 0x10, 0, 0, 255]);
    send_command(interface, &long);
    // The mock execution issues a new SETUP after the final packet.
    // SAFETY: No controller or Core borrow is live during these foreground polls.
    unsafe {
        poll::<CallbackProvider>();
        policy(|p| assert_eq!(p.exchanges, 2));
        setup(VENDOR_INTERFACE_IN, 1, 0, interface, 2);
        assert_eq!(read_control(&mut bytes), 2);
        assert_eq!(&bytes[..2], &[0, 1]);
        controller(|c| c.now += 2000);
        poll::<CallbackProvider>();
        let resets = policy(|p| p.resets);
        assert!(block_competitor());
        policy(|p| assert_eq!(p.resets, resets));
        setup(VENDOR_INTERFACE_OUT, 0, 0, interface, 0);
        setup(VENDOR_INTERFACE_IN, 2, 0, interface, 1);
        assert_eq!(read_control(&mut bytes), 1);
        assert_eq!(bytes[0], STATUS_IDLE);
        poll::<CallbackProvider>();
    }
    policy(|p| {
        assert_eq!(p.exchanges, 2);
        p.exchange_error = true;
    });
    send_command(interface, &SELECT);
    policy(|p| assert_eq!(p.exchanges, 3));
    setup(
        VENDOR_INTERFACE_IN,
        1,
        0,
        interface,
        u16::try_from(RESPONSE_LIMIT).unwrap(),
    );
    assert_eq!(read_control(&mut bytes), 2);
    assert_eq!(&bytes[..2], &[0x6f, 0]);
    controller(|c| c.now += 2000);
    // SAFETY: The foreground owns both the timeout poll and the bytes released after reset.
    unsafe {
        poll::<CallbackProvider>();
        policy(|p| p.exchange_error = false);
        policy(|p| p.reset_during_exchange = true);
        send_command(interface, &SELECT);
        policy(|p| assert_eq!(p.exchanges, 4));
        controller(|c| assert!(!c.ready));
        poll::<CallbackProvider>();
        assert!(
            core::slice::from_raw_parts(shared, RESPONSE_LIMIT)
                .iter()
                .all(|&byte| byte == 0)
        );
    }
    policy(|p| p.reset_during_exchange = false);
    configure();
    // SAFETY: The masked fixture serializes each reset with its foreground cleanup.
    unsafe {
        poll::<CallbackProvider>();
        begin_command(interface, &SELECT);
        queue_packet(&SELECT);
        bus_reset();
        controller(|c| assert!(!c.ready));
        assert_eq!(ck_usb_configured(), 0);
        poll::<CallbackProvider>();
        policy(|p| assert_eq!(p.exchanges, 4));
        assert!(!block_competitor());
        setup(DEVICE_OUT, SET_ADDRESS, u16::from(ADDRESS), 0, 0);
        status();
        setup(DEVICE_OUT, SET_CONFIGURATION, 1, 0, 0);
        status();
        crate::transport::webusb::service_reset::<CallbackProvider>();
    }
    assert!(service_complete(service_generation()));
    setup(VENDOR_INTERFACE_IN, 2, 0, interface, 1);
    assert_eq!(read_control(&mut bytes), 1);
    assert_eq!(bytes[0], STATUS_IDLE);
    retained_lifecycle();
    // Whole-envelope rejection must produce a pollable APDU status
    // without beginning a Core frame or cancelling its selected context.
    send_command(interface, &SELECT);
    setup(VENDOR_INTERFACE_IN, 1, 0, interface, 2);
    assert_eq!(read_control(&mut bytes), 2);
    let exchanges = policy(|p| p.exchanges);
    let resets = policy(|p| p.resets);
    // A zero-length command cannot carry an OUT packet. Conversely an
    // early zero-length packet cannot finish a nonempty command.
    for length in [0, 5] {
        setup(VENDOR_INTERFACE_OUT, 0, 0, interface, length);
        // SAFETY: The masked controller services EP0. Foreground polls
        // happen after the IRQ has finished publishing the packet.
        unsafe {
            if length == 0 {
                queue_packet(&SELECT);
            } else {
                assert_eq!(ck_usb_out(0, core::ptr::null(), 0), 1);
            }
            poll::<CallbackProvider>();
            controller(|c| assert!(c.halted[0] && c.halted[1]));
            crate::transport::webusb::assert_packet_erased();
            poll::<CallbackProvider>();
        }
        policy(|p| assert_eq!((p.exchanges, p.resets), (exchanges, resets)));
        setup(VENDOR_INTERFACE_IN, 2, 0, interface, 1);
        assert_eq!(read_control(&mut bytes), 1);
        assert_eq!(bytes[0], STATUS_IDLE);
    }
    // With no stray OUT, a zero-length envelope still returns WRONG_LENGTH.
    begin_command(interface, &[]);
    // SAFETY: The serialized foreground owns the queued empty command.
    unsafe { poll::<CallbackProvider>() };
    status();
    setup(VENDOR_INTERFACE_IN, 1, 0, interface, 2);
    assert_eq!(read_control(&mut bytes), 2);
    assert_eq!(&bytes[..2], &[0x67, 0]);
    let malformed = [0, 0x20, 0, 0, 9, 1, 2, 3, 4, 5, 6, 7, 8];
    send_command(interface, &malformed);
    policy(|p| {
        assert_eq!(p.exchanges, exchanges);
        assert_eq!(p.resets, resets);
    });
    // A status-only reply must discard all command bytes before IN.
    // SAFETY: The serialized fixture owns the mailbox and the response has not entered IN.
    unsafe {
        crate::transport::webusb::assert_packet_erased();
        assert!(
            core::slice::from_raw_parts(shared.add(2), malformed.len() - 2)
                .iter()
                .all(|&b| b == 0)
        );
        setup(VENDOR_INTERFACE_IN, 1, 0, interface, 2);
        assert_eq!(read_control(&mut bytes), 2);
        assert_eq!(&bytes[..2], &[0x67, 0]);
        crate::transport::webusb::service_reset::<CallbackProvider>();
        assert_eq!(core::slice::from_raw_parts(shared, 2), &[0, 0]);
    }
    timeout_during_in(interface);
}

// Timeout closes EP0 IN, which calls back into WebUSB reset. The foreground
// must consume that reset in the same poll, after the controller releases IN.
fn timeout_during_in(interface: u16) {
    use canokey_core::runtime::usb::REPLY_TIMEOUT_MS;
    send_command(interface, &SELECT);
    setup(VENDOR_INTERFACE_IN, 1, 0, interface, 256);
    let resets = policy(|p| p.resets);
    controller(|c| c.now += REPLY_TIMEOUT_MS - 1);
    // SAFETY: The fixture serializes controller progress and transport polls.
    unsafe { poll::<CallbackProvider>() };
    controller(|c| {
        assert!(c.pending[0]);
        c.now += 1;
    });
    policy(|p| assert_eq!(p.resets, resets));
    // SAFETY: After cancellation the foreground owns the released allocation.
    unsafe {
        poll::<CallbackProvider>();
        assert!(!block_competitor());
        let shared = crate::transport::ccid::response_buffer().cast::<u8>();
        assert!(
            core::slice::from_raw_parts(shared, RESPONSE_LIMIT)
                .iter()
                .all(|&b| b == 0)
        );
    }
    controller(|c| assert!(!c.pending[0] && c.halted[1]));
    policy(|p| assert_eq!(p.resets, resets + 1));
}

fn retained_lifecycle() {
    let interface = u16::from(INTERFACES.hid);
    let mut bytes = [0; 2];
    for reset in [false, true] {
        for hold in [false, true] {
            send_command(interface, &SELECT);
            if hold {
                setup(VENDOR_INTERFACE_IN, 1, 0, interface, 2);
                assert_eq!(read_control(&mut bytes), 2);
            }
            let exchanges = policy(|p| p.exchanges);
            if reset {
                bus_reset();
                setup(DEVICE_OUT, SET_ADDRESS, u16::from(ADDRESS), 0, 0);
                status();
            } else {
                setup(DEVICE_OUT, SET_CONFIGURATION, 0, 0, 0);
                status();
            }
            setup(DEVICE_OUT, SET_CONFIGURATION, 1, 0, 0);
            status();
            controller(|c| assert!(!c.ready));
            for request in [1, 0] {
                setup(VENDOR_INTERFACE_IN, 2, 0, interface, 1);
                assert_eq!(read_control(&mut bytes), 1);
                assert_eq!(bytes[0], if hold { STATUS_HOLD } else { STATUS_RESPONSE });
                setup(
                    if request == 0 {
                        VENDOR_INTERFACE_OUT
                    } else {
                        VENDOR_INTERFACE_IN
                    },
                    request,
                    0,
                    interface,
                    u16::try_from(SELECT.len()).unwrap(),
                );
                controller(|c| assert!(c.halted[0] && c.halted[1]));
            }
            // SAFETY: The serialized foreground consumes the pending reset.
            unsafe {
                poll::<CallbackProvider>();
            }
            policy(|p| assert_eq!(p.exchanges, exchanges));
            assert!(service_complete(service_generation()));
            setup(VENDOR_INTERFACE_IN, 2, 0, interface, 1);
            assert_eq!(read_control(&mut bytes), 1);
            assert_eq!(bytes[0], STATUS_IDLE);
            setup(VENDOR_INTERFACE_IN, 1, 0, interface, 2);
            controller(|c| assert!(c.halted[0] && c.halted[1]));
        }
    }
}
