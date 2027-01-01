// SPDX-License-Identifier: Apache-2.0
//! Actual NFC facade, link and IRQ state with register and applet substitutes.
use super::*;
use core::cell::RefCell;
const RESPONSE_PAYLOAD: usize = 40;
// Empty-AID SELECT and GET RESPONSE exercise the shared short APDU buffer.
const SELECT: [u8; 5] = [0x00, 0xa4, 0x04, 0x00, 0x00];
// ISO-DEP I-block, SELECT body, and two CRC bytes ignored by the chip facade.
const COMMAND: [u8; 8] = [0x02, 0x00, 0xa4, 0x04, 0x00, 0x00, 0x00, 0x00];
// FIDO SELECT-by-name I-block followed by two chip-checked CRC bytes.
const FIDO_SELECT: [u8; 16] = [
    0x02, 0x00, 0xa4, 0x04, 0x00, 0x08, 0xa0, 0x00, 0x00, 0x06, 0x47, 0x2f, 0x00, 0x01, 0x00, 0x00,
];
// Extended CTAP APDU with one payload byte and the next I-block sequence bit.
const FIDO_EXTENDED: [u8; 11] = [
    0x03, 0x80, 0x10, 0x00, 0x00, 0x00, 0x00, 0x01, 0x04, 0x00, 0x00,
];
struct Stage {
    bytes: [u8; canokey_core::config::CTAP_MAX_REQUEST],
    held: bool,
    writes: usize,
    closes: usize,
}
fn stage<T>(run: impl FnOnce(&mut Stage) -> T) -> T {
    const INITIAL: Stage = Stage {
        bytes: [0; canokey_core::config::CTAP_MAX_REQUEST],
        held: false,
        writes: 0,
        closes: 0,
    };
    std::thread_local! {
        static STAGE: RefCell<Stage> = const { RefCell::new(INITIAL) };
    }
    STAGE.with_borrow_mut(run)
}
pub(super) fn prepare(prefix: &[u8; 7]) -> Result<(), Rejection> {
    if prefix[..2] != [0x80, 0x10] {
        return Err(Rejection::Status(Sw::WRONG_LENGTH));
    }
    if controller(|c| !c.fido) {
        return Err(Rejection::Status(Sw::FILE_NOT_FOUND));
    }
    if prefix[2] & 0x7f != 0 || prefix[3] != 0 {
        return Err(Rejection::Status(Sw::WRONG_P1P2));
    }
    if stage(|s| usize::from(u16::from_be_bytes([prefix[5], prefix[6]])) > s.bytes.len()) {
        return Err(Rejection::TooLarge);
    }
    stage(|s| {
        assert!(!s.held);
        s.held = true;
    });
    Ok(())
}
pub(super) fn stage_write(offset: usize, bytes: &[u8]) -> bool {
    controller(|c| assert_eq!(c.masked, 0));
    stage(|s| {
        assert!(s.held);
        s.bytes[offset..offset + bytes.len()].copy_from_slice(bytes);
        s.writes += 1;
    });
    if controller(|c| core::mem::take(&mut c.reset_in_stage_write)) {
        activate();
    }
    true
}
pub(super) fn stage_read(offset: usize, out: &mut [u8]) -> bool {
    stage(|s| {
        assert!(s.held);
        out.copy_from_slice(&s.bytes[offset..offset + out.len()]);
    });
    true
}
pub(super) fn stage_close() {
    stage(|s| {
        assert!(s.held);
        s.bytes.fill(0);
        s.held = false;
        s.closes += 1;
    });
}
pub(super) unsafe fn dispatch<P: Provider>(
    request: &mut Request,
    buffer: &mut [u8; apdu::SHORT_FRAME_BYTES],
) -> Outcome {
    let mut backend = Stager::<P>(core::marker::PhantomData);
    let result = request.finish(buffer, &mut backend);
    let mut input = std::vec![0; request.len()];
    if result.is_ok() {
        assert!(request.read(0, &mut input, buffer, &mut backend));
    }
    let info = apdu::parse(&input).ok().map(|command| command.info);
    request.reset(&mut backend);
    match result {
        Err(rejection) => {
            let status;
            let response: &[u8] = match rejection {
                Rejection::TooLarge => &[0x39, 0x90, 0],
                Rejection::Status(sw) => {
                    status = sw.bytes();
                    &status
                }
            };
            buffer[..response.len()].copy_from_slice(response);
            Outcome {
                length: i32::try_from(response.len()).unwrap(),
                info: None,
                fido: false,
            }
        }
        Ok(()) => {
            assert!(
                !stage(|s| s.held),
                "PKE must be released before command execution"
            );
            // Short commands reuse the reply buffer. Only extended input
            // comes from a separate allocation.
            let separate = (input.len() > buffer.len()).then_some(input.as_slice());
            // SAFETY: The serialized NFC poller owns this exchange and its progress callbacks.
            let length = unsafe {
                exchange(
                    canokey_core::runtime::owners::OWNER_NFC,
                    separate,
                    input.len(),
                    buffer,
                )
            };
            Outcome {
                length,
                info,
                fido: controller(|c| c.fido),
            }
        }
    }
}
struct Controller {
    masked: u32,
    now: u32,
    flags: [u8; wire::FM_IRQ_BYTES],
    rx: [u8; wire::FRAME_LIMIT],
    rxlen: usize,
    tx: [u8; wire::FRAME_LIMIT],
    txlen: usize,
    calls: usize,
    resets: usize,
    sends: usize,
    resets_in_core: usize,
    reset_in_core: bool,
    reset_in_stage_write: bool,
    waiting_in_core: bool,
    #[cfg(feature = "nfc-presence")]
    take_up_in_core: bool,
    fido: bool,
    continuation: usize,
    response_total: usize,
    response_offset: usize,
    response_chunk: usize,
    executed_len: usize,
    get_response_les: std::vec::Vec<u32>,
    timer: Option<unsafe extern "C" fn()>,
}
impl Controller {
    const fn new() -> Self {
        Self {
            masked: 0,
            now: 0,
            flags: [0; wire::FM_IRQ_BYTES],
            rx: [0; wire::FRAME_LIMIT],
            rxlen: 0,
            tx: [0; wire::FRAME_LIMIT],
            txlen: 0,
            calls: 0,
            resets: 0,
            sends: 0,
            resets_in_core: 0,
            reset_in_core: false,
            reset_in_stage_write: false,
            waiting_in_core: false,
            #[cfg(feature = "nfc-presence")]
            take_up_in_core: false,
            fido: false,
            continuation: 0,
            response_total: RESPONSE_PAYLOAD * 2,
            response_offset: 0,
            response_chunk: RESPONSE_PAYLOAD,
            executed_len: 0,
            get_response_les: std::vec::Vec::new(),
            timer: None,
        }
    }
}
fn controller<T>(run: impl FnOnce(&mut Controller) -> T) -> T {
    std::thread_local! {
        static CONTROLLER: RefCell<Controller> = const { RefCell::new(Controller::new()) };
    }
    CONTROLLER.with_borrow_mut(run)
}
pub(crate) unsafe fn ck_nfc_io_lock() -> u32 {
    controller(|c| core::mem::replace(&mut c.masked, 1))
}
pub(crate) unsafe fn ck_nfc_io_unlock(prior: u32) {
    controller(|c| c.masked = prior);
}
pub(crate) unsafe fn ck_nfc_io_select(_active: u8) {}
pub(crate) unsafe fn ck_nfc_io_delay(_milliseconds: u16) {}
pub(crate) unsafe fn ck_nfc_io_now() -> u32 {
    controller(|c| c.now)
}
pub(crate) unsafe fn ck_nfc_io_schedule(
    callback: Option<unsafe extern "C" fn()>,
    milliseconds: u16,
) {
    controller(|c| assert_ne!(c.masked, 0));
    assert!(callback.is_none() || milliseconds == wire::WTX_INTERVAL_MS);
    controller(|c| c.timer = callback);
}
pub(crate) unsafe fn ck_nfc_io_read(address: u16, out: *mut u8, length: u8) -> i32 {
    // SAFETY: The fixture caller supplies a live buffer for the ABI byte count.
    let out = unsafe { core::slice::from_raw_parts_mut(out, usize::from(length)) };
    controller(|c| {
        assert_ne!(c.masked, 0);
        match address {
            wire::FM_REG_MAIN_IRQ => {
                out.copy_from_slice(&c.flags);
                c.flags.fill(0);
            }
            wire::FM_REG_FIFO_WORDCNT => {
                assert_eq!(out.len(), 1);
                out[0] = u8::try_from(c.rxlen).unwrap();
            }
            wire::FM_REG_FIFO_ACCESS => out.copy_from_slice(&c.rx[..c.rxlen]),
            wire::FM_REG_RF_STATUS => out[0] = wire::FM_STATE_RATS << 4,
            wire::FM_REG_RF_RATS => out[0] = wire::fsci(wire::FRAME_LIMIT) << 4,
            _ => panic!("unexpected NFC register {address:#x}"),
        }
        0
    })
}
pub(crate) unsafe fn ck_nfc_io_write(address: u16, bytes: *const u8, length: u8) -> i32 {
    // SAFETY: The fixture caller supplies a live buffer for the ABI byte count.
    let bytes = unsafe { core::slice::from_raw_parts(bytes, usize::from(length)) };
    controller(|c| {
        assert_ne!(c.masked, 0);
        match address {
            wire::FM_REG_FIFO_ACCESS => {
                assert!(bytes.len() <= wire::FRAME_LIMIT - 2);
                c.tx[..bytes.len()].copy_from_slice(bytes);
                c.txlen = bytes.len();
            }
            wire::FM_REG_RF_TXEN => {
                assert_eq!(bytes, &[wire::FM_RF_TX_ENABLE]);
                c.sends += 1;
                c.flags[0] |= wire::FM_MAIN_TX_DONE;
            }
            wire::FM_REG_RESET_SILENCE
            | wire::FM_REG_MAIN_IRQ_MASK
            | wire::FM_REG_FIFO_IRQ_MASK
            | wire::FM_REG_FIFO_CLEAR => {}
            _ => panic!("unexpected NFC register {address:#x}"),
        }
        0
    })
}
#[cfg(feature = "usb-device")]
pub(crate) unsafe fn deinit() {
    controller(|c| assert_eq!(c.masked, 0));
}
pub(crate) unsafe fn ck_core_reset() {
    controller(|c| {
        assert_eq!(c.masked, 0);
        c.resets += 1;
    });
}
fn frame(bytes: &[u8]) {
    controller(|c| {
        c.rx[..bytes.len()].copy_from_slice(bytes);
        c.rxlen = bytes.len();
        c.flags[0] |= wire::FM_MAIN_RX_DONE;
    });
    // SAFETY: The transport fixture serializes this call and owns the fake controller state.
    unsafe { nfc_handler() };
}
fn activate() {
    controller(|c| c.flags[0] = wire::FM_MAIN_ACTIVE);
    // SAFETY: The transport fixture serializes this call and owns the fake controller state.
    unsafe { nfc_handler() };
}
pub(super) unsafe fn exchange(
    owner: u8,
    separate: Option<&[u8]>,
    length: usize,
    buffer: &mut [u8],
) -> i32 {
    controller(|c| assert_eq!(c.masked, 0));
    assert_eq!(owner, canokey_core::runtime::owners::OWNER_NFC);
    assert_eq!(buffer.as_mut_ptr(), response_buffer());
    assert_eq!(
        buffer.len(),
        if separate.is_some() && length <= apdu::SHORT_FRAME_BYTES {
            apdu::SHORT_REPLY_BYTES
        } else {
            apdu::SHORT_FRAME_BYTES
        }
    );
    controller(|c| c.calls += 1);
    let input = separate.unwrap_or_else(|| &buffer[..length]);
    assert_eq!(input.len(), length);
    // Read all input before mutating the aliased shared response allocation.
    if controller(|c| c.fido) {
        // SAFETY: The transport fixture serializes this call and owns the fake controller state.
        assert_ne!(unsafe { ck_nfc_progress() }, 0);
        if input[1] == apdu::INS_SELECT {
            assert_eq!(length, FIDO_SELECT.len() - 3);
            buffer[..2].copy_from_slice(&[0x90, 0]);
            return 2;
        }
        let command = apdu::parse(input).unwrap();
        let le = command.info.le.unwrap_or(65536) as usize;
        let initial = input[1] == 0x10;
        if initial {
            assert_eq!(input[4], 0);
        } else {
            assert_eq!(&input[..4], &apdu::GET_RESPONSE[..4]);
        }
        let reply = &mut buffer[..apdu::SHORT_REPLY_BYTES];
        return controller(|c| {
            if initial {
                c.continuation = 0;
                c.response_offset = 0;
                c.executed_len = length;
            } else {
                c.continuation += 1;
                c.get_response_les.push(u32::try_from(le).unwrap());
            }
            let n = (c.response_total - c.response_offset)
                .min(c.response_chunk)
                .min(le);
            for (i, byte) in reply[..n].iter_mut().enumerate() {
                // The fixture repeats the byte pattern every 256 bytes.
                #[allow(clippy::cast_possible_truncation)]
                let value = (c.response_offset + i) as u8;
                *byte = value;
            }
            c.response_offset += n;
            reply[n] = if c.response_offset < c.response_total {
                0x61
            } else {
                0x90
            };
            reply[n + 1] = 0;
            i32::try_from(n + 2).unwrap()
        });
    } else {
        assert_eq!(
            input,
            if separate.is_none() {
                &SELECT
            } else {
                &apdu::GET_RESPONSE
            }
        );
        // SAFETY: The transport fixture serializes this call and owns the fake controller state.
        assert_ne!(unsafe { ck_nfc_progress() }, 0);
        #[cfg(feature = "nfc-presence")]
        if controller(|c| core::mem::take(&mut c.take_up_in_core)) {
            assert_eq!(is_nfc(), 1);
            // SAFETY: This is the foreground Core callback, with a live fake clock.
            unsafe {
                assert!(take_up());
                assert!(!take_up());
            }
        }
        if controller(|c| c.waiting_in_core) {
            controller(|c| c.now += u32::from(wire::WTX_INTERVAL_MS));
            let callback = controller(|c| c.timer.take().unwrap());
            // SAFETY: The fixture invokes the callback it captured from the device timer registration.
            unsafe { callback() };
            controller(|c| assert_eq!(&c.tx[..c.txlen], &[wire::PCB_WTX, 1]));
        }
        if controller(|c| c.reset_in_core) {
            controller(|c| c.resets_in_core = c.resets);
            activate();
            // SAFETY: The transport fixture serializes this call and owns the fake controller state.
            assert_eq!(unsafe { ck_nfc_progress() }, 0);
            controller(|c| assert_eq!(c.resets, c.resets_in_core));
        }
    }
    let reply = &mut buffer[..apdu::SHORT_REPLY_BYTES];
    for (i, byte) in reply[..RESPONSE_PAYLOAD].iter_mut().enumerate() {
        *byte = u8::try_from(i).unwrap();
    }
    reply[RESPONSE_PAYLOAD..RESPONSE_PAYLOAD + 2].copy_from_slice(&[0x90, 0]);
    i32::try_from(RESPONSE_PAYLOAD + 2).unwrap()
}
fn poll() {
    // SAFETY: The transport fixture serializes this call and owns the fake controller state.
    unsafe { super::poll::<crate::callback_provider::CallbackProvider>() };
    if controller(|c| c.flags[0] & wire::FM_MAIN_TX_DONE != 0) {
        // Complete the RF send before the fixture advances its clock.
        // SAFETY: The fixture owns the serialized NFC runtime and controller.
        unsafe {
            nfc_handler();
            super::poll::<crate::callback_provider::CallbackProvider>();
        }
    }
}
#[cfg(feature = "usb-device")]
#[test]
fn nfc_frame_survives_usb_cleanup_and_is_discarded_on_reinit() {
    use crate::callback_provider::CallbackProvider;
    use crate::transport::ccid;

    let _guard = crate::TRANSPORT_TEST_LOCK.lock().unwrap();
    controller(|c| *c = Controller::new());
    // SAFETY: The fixture serializes both transports and emulates boot with IRQs stopped.
    unsafe {
        ck_nfc_set_mode(0);
        init::<CallbackProvider>();
        frame(&COMMAND);
        init::<CallbackProvider>();
        poll();
        controller(|c| assert_eq!(c.calls, 0));

        frame(&COMMAND);
        ccid::io::ck_ccid_packet_reset();
        poll();
        controller(|c| assert_eq!(c.calls, 1));
        poll();
        controller(|c| assert_eq!(c.sends, 1));

        // The APDU for retransmission must outlive reuse of the RF frame.
        let reply = controller(|c| c.tx);
        frame(&[0xa2, 0, 0]);
        poll();
        controller(|c| assert_eq!(c.sends, 2));
        controller(|c| assert_eq!(c.tx, reply));
        ck_nfc_set_mode(0);
    }
}
#[test]
fn inactive_irq_clears_flags_and_restores_the_saved_mask() {
    let _guard = crate::TRANSPORT_TEST_LOCK.lock().unwrap();
    controller(|c| {
        *c = Controller::new();
        c.masked = 1;
        c.flags[0] = wire::FM_MAIN_ACTIVE;
    });
    // SAFETY: The fixture owns both controllers and simulates an already masked IRQ.
    unsafe {
        ck_nfc_set_mode(0);
        nfc_handler();
        timer();
    }
    assert_eq!(is_nfc(), 0);
    controller(|c| {
        assert_eq!(c.flags, [0; wire::FM_IRQ_BYTES]);
        assert_eq!(c.masked, 1);
        assert!(c.timer.is_none());
        assert_eq!(c.sends, 0);
    });
}

#[cfg(feature = "nfc-presence")]
#[test]
fn foreground_can_consume_presence_during_a_wtx_exchange() {
    let _guard = crate::TRANSPORT_TEST_LOCK.lock().unwrap();
    controller(|c| {
        *c = Controller::new();
        c.waiting_in_core = true;
        c.take_up_in_core = true;
    });
    // SAFETY: The serialized fixture owns the controllers and the boot clock.
    unsafe {
        ck_nfc_set_mode(1);
        init::<crate::callback_provider::CallbackProvider>();
    }
    frame(&COMMAND);
    poll();
    controller(|c| {
        assert!(!c.take_up_in_core);
        assert_eq!(c.calls, 1);
        assert_eq!(c.masked, 0);
        assert!(c.timer.is_none());
    });
    activate();
    poll();
    // SAFETY: The same foreground still owns the mode latch and clock.
    unsafe {
        assert!(!take_up());
        ck_nfc_set_mode(0);
    }
}

#[cfg(feature = "nfc-presence")]
#[test]
fn nfc_up_expires_and_is_rearmed_only_at_boot() {
    let _guard = crate::TRANSPORT_TEST_LOCK.lock().unwrap();
    controller(|c| *c = Controller::new());
    // SAFETY: The fixture owns the serialized NFC runtime and its clock.
    unsafe {
        ck_nfc_set_mode(0);
        assert!(!take_up());
        ck_nfc_set_mode(1);
        init::<crate::callback_provider::CallbackProvider>();
        activate();
        poll();
        controller(|c| c.now = NFC_UP_LIMIT_MS - 1);
        assert!(take_up());
        activate();
        poll();
        assert!(!take_up());

        // A command checks the deadline even before the next polling iteration.
        ck_nfc_set_mode(1);
        controller(|c| c.now = NFC_UP_LIMIT_MS);
        assert!(!take_up());

        ck_nfc_set_mode(1);
        poll();
        controller(|c| c.now = 0);
        assert!(!take_up());
        ck_nfc_set_mode(1);
        assert!(take_up());
        assert!(!take_up());
        ck_nfc_set_mode(0);
    }
}
#[test]
fn nfc_link_chaining_wtx_reset_and_fido_aggregation() {
    let _guard = crate::TRANSPORT_TEST_LOCK.lock().unwrap();
    controller(|c| *c = Controller::new());
    // SAFETY: The transport fixture serializes this call and owns the fake controller state.
    unsafe { init::<crate::callback_provider::CallbackProvider>() };
    assert_ne!(is_nfc(), 0);
    controller(|c| assert_eq!(c.resets, 1));
    frame(&COMMAND);
    poll();
    controller(|c| {
        assert_eq!(c.calls, 1);
        assert_eq!(c.sends, 0);
    });
    poll();
    controller(|c| {
        assert_eq!(c.sends, 1);
        assert_eq!(c.txlen, 30);
        assert_eq!(c.tx[0], 0x12);
    });
    // The first fragment carries only 29 payload bytes.
    for i in 0..29 {
        controller(|c| assert_eq!(c.tx[i + 1], u8::try_from(i).unwrap()));
    }
    // R-block with the current sequence requests the same chained reply again.
    frame(&[0xa2, 0, 0]);
    poll();
    controller(|c| {
        assert_eq!(c.sends, 2);
        assert_eq!(c.tx[0], 0x12);
        assert_eq!(c.calls, 1);
    });
    frame(&[0xa3, 0, 0]);
    poll();
    controller(|c| {
        assert_eq!(c.sends, 3);
        assert_eq!(c.txlen, 14);
        assert_eq!(c.tx[0], 3);
        assert_eq!(&c.tx[12..14], &[0x90, 0]);
        c.now += 1000;
    });
    poll();
    controller(|c| assert_eq!(c.resets, 1));
    #[cfg(feature = "usb-ccid")]
    const ALLOCATION: usize = crate::transport::ccid::SHARED_IO_BYTES;
    #[cfg(not(feature = "usb-ccid"))]
    const ALLOCATION: usize = apdu::SHORT_FRAME_BYTES;
    // SAFETY: The serialized NFC fixture exclusively owns the shared allocation.
    unsafe {
        core::slice::from_raw_parts_mut(response_buffer(), ALLOCATION)[apdu::SHORT_FRAME_BYTES..]
            .fill(0xa5);
    }
    activate();
    poll();
    controller(|c| assert_eq!(c.resets, 2));
    // SAFETY: The serialized fixture still owns the allocation after reset.
    let released = unsafe { core::slice::from_raw_parts(response_buffer(), ALLOCATION) };
    assert!(released.iter().all(|&byte| byte == 0));
    controller(|c| c.waiting_in_core = true);
    frame(&COMMAND);
    poll();
    let sent = controller(|c| c.sends);
    poll();
    controller(|c| assert_eq!(c.sends, sent));
    // WTX echo releases the reply withheld during applet execution.
    frame(&[wire::PCB_WTX, 1, 0, 0]);
    poll();
    controller(|c| {
        assert_eq!(c.sends, sent + 1);
        assert_eq!(c.tx[0], 0x12);
        c.waiting_in_core = false;
    });
    activate();
    poll();
    controller(|c| c.reset_in_core = true);
    frame(&COMMAND);
    poll();
    let sent = controller(|c| c.sends);
    controller(|c| assert_eq!(c.resets, c.resets_in_core));
    poll();
    controller(|c| {
        assert_eq!(c.resets, c.resets_in_core + 1);
        assert_eq!(c.sends, sent);
        c.reset_in_core = false;
    });
    activate();
    frame(&COMMAND);
    poll();
    let calls = controller(|c| c.calls);
    poll();
    controller(|c| assert_eq!(c.calls, calls + 1));
    poll();
    controller(|c| assert_eq!(c.masked, 0));
    activate();
    poll();
    controller(|c| c.fido = true);
    frame(&FIDO_SELECT);
    poll();
    poll();
    controller(|c| {
        assert_eq!(c.txlen, 3);
        assert_eq!(c.tx[1], 0x90);
    });
    frame(&FIDO_EXTENDED);
    poll();
    poll();
    let mut collected = [0; RESPONSE_PAYLOAD * 2 + 2];
    let mut total = 0;
    for blocks in 0..8 {
        let pcb = controller(|c| {
            let n = c.txlen - 1;
            collected[total..total + n].copy_from_slice(&c.tx[1..c.txlen]);
            total += n;
            c.tx[0]
        });
        if pcb & 0x10 == 0 {
            break;
        }
        assert!(blocks < 7);
        let sequence = (pcb ^ 1) & 1;
        frame(&[0xa2 | sequence, 0, 0]);
        poll();
        if controller(|c| c.continuation == 1 && total == RESPONSE_PAYLOAD) {
            poll();
        }
    }
    assert_eq!(total, collected.len());
    controller(|c| assert_eq!(c.continuation, 1));
    for (i, byte) in collected[..RESPONSE_PAYLOAD * 2].iter().enumerate() {
        // This fixture checks two 40-byte payloads.
        assert_eq!(*byte, u8::try_from(i).unwrap());
    }
    assert_eq!(&collected[RESPONSE_PAYLOAD * 2..], &[0x90, 0]);
    controller(|c| c.fido = false);
    activate();
    poll();
    controller(|c| c.waiting_in_core = true);
    frame(&COMMAND);
    poll();
    let sent = controller(|c| c.sends);
    let resets = controller(|c| c.resets);
    controller(|c| c.now += 200);
    poll();
    controller(|c| {
        assert_eq!(c.resets, resets + 1);
        assert_eq!(c.sends, sent);
    });
    // SAFETY: The transport fixture serializes this call and owns the fake controller state.
    assert_eq!(unsafe { ck_nfc_progress() }, 0);
    controller(|c| assert_eq!(c.masked, 0));
    // Release the mode latch so the serialized USB fixture can run afterwards.
    // SAFETY: The transport fixture serializes this call and owns the fake controller state.
    unsafe { ck_nfc_set_mode(0) };
}

// Drive actual facade I-blocks and ACKs; no direct call to dispatch/execute.
fn exchange_blocks(command: &[u8], mut number: u8, repeat: bool) -> (std::vec::Vec<u8>, u8) {
    let parts = command.chunks(wire::INF_LIMIT);
    let count = parts.len();
    for (index, bytes) in parts.enumerate() {
        let mut packet = std::vec![0x02 | number | if index + 1 < count { 0x10 } else { 0 }];
        packet.extend_from_slice(bytes);
        packet.extend_from_slice(&[0, 0]);
        frame(&packet);
        poll();
        if index + 1 < count {
            if repeat {
                let writes = stage(|s| s.writes);
                frame(&packet);
                poll();
                stage(|s| assert_eq!(s.writes, writes));
            }
            number ^= 1;
        }
    }
    poll();
    let mut result = std::vec::Vec::new();
    for _ in 0..3000 {
        let (pcb, sent) = controller(|c| {
            result.extend_from_slice(&c.tx[1..c.txlen]);
            (c.tx[0], c.sends)
        });
        number = (pcb ^ 1) & 1;
        if pcb & 0x10 == 0 {
            return (result, number);
        }
        frame(&[0xa2 | number, 0, 0]);
        poll();
        if controller(|c| c.sends == sent) {
            poll(); // Internal GET RESPONSE computed, then released to RF.
        }
        controller(|c| assert_eq!(c.sends, sent + 1));
    }
    panic!("NFC response did not terminate");
}

#[test]
fn large_requests_finite_le_remainder_and_staged_reset() {
    let _guard = crate::TRANSPORT_TEST_LOCK.lock().unwrap();
    for le in [
        None,
        Some(1u32),
        Some(255),
        Some(256),
        Some(257),
        Some(65535),
        Some(65536),
    ] {
        controller(|c| *c = Controller::new());
        // SAFETY: The transport fixture serializes this call and owns the fake controller state.
        unsafe { init::<crate::callback_provider::CallbackProvider>() };
        controller(|c| {
            c.fido = true;
            c.response_total = 700;
            c.response_chunk = 256;
        });
        let mut command = std::vec![0x80, 0x10, 0, 0, 0, 0x03, 0x00];
        command.resize(7 + 768, 0x5a);
        if let Some(limit) = le {
            // Extended Le encodes its maximum (65536) as 0x0000.
            #[allow(clippy::cast_possible_truncation)]
            let wire_limit = limit as u16;
            command.extend_from_slice(&wire_limit.to_be_bytes());
        }
        let closed = stage(|s| s.closes);
        let (result, number) = exchange_blocks(&command, 0, true);
        let emitted = le.unwrap_or(65536).min(700) as usize;
        controller(|c| assert_eq!(c.executed_len, command.len()));
        stage(|s| assert_eq!(s.closes, closed + 1));
        stage(|s| assert!(!s.held));
        stage(|s| assert!(s.bytes.iter().all(|byte| *byte == 0)));
        assert_eq!(result.len(), emitted + 2);
        assert_eq!(
            &result[emitted..],
            if emitted == 700 {
                &[0x90, 0]
            } else {
                &[0x61, 0]
            }
        );
        for (index, byte) in result[..emitted].iter().enumerate() {
            // The fixture repeats the byte pattern every 256 bytes.
            #[allow(clippy::cast_possible_truncation)]
            let expected = index as u8;
            assert_eq!(*byte, expected);
        }
        if le == Some(257) {
            controller(|c| assert_eq!(c.get_response_les, [1]));
        }
        if emitted < 700 {
            // Finite Le must preserve pending bytes for a reader's continuation.
            let (remainder, _) = exchange_blocks(&apdu::GET_RESPONSE, number, false);
            let n = (700 - emitted).min(256);
            assert_eq!(remainder.len(), n + 2);
            // Resume the same repeating byte pattern at the emitted offset.
            #[allow(clippy::cast_possible_truncation)]
            let expected = emitted as u8;
            assert_eq!(remainder[0], expected);
        }
        // SAFETY: The transport fixture serializes this call and owns the fake controller state.
        unsafe { ck_nfc_set_mode(0) };
    }
    controller(|c| *c = Controller::new());
    // SAFETY: The transport fixture serializes this call and owns the fake controller state.
    unsafe { init::<crate::callback_provider::CallbackProvider>() };
    controller(|c| c.fido = true);
    let mut packet = std::vec![0x12, 0x80, 0x10, 0, 0, 0, 0x03, 0x00];
    packet.extend_from_slice(&[0x5a; 20]);
    packet.extend_from_slice(&[0, 0]);
    for during_write in [false, true] {
        let closes = stage(|s| s.closes);
        let calls = controller(|c| c.calls);
        let sends = controller(|c| c.sends);
        controller(|c| c.reset_in_stage_write = during_write);
        packet[0] = if during_write {
            wire::PCB_I
        } else {
            wire::PCB_I_CHAIN
        };
        frame(&packet);
        poll();
        controller(|c| assert_eq!(c.calls, calls));
        if during_write {
            controller(|c| assert_eq!(c.sends, sends));
        } else {
            stage(|s| assert!(s.held));
            activate();
        }
        poll();
        stage(|s| assert!(!s.held));
        stage(|s| assert_eq!(s.closes, closes + 1));
        stage(|s| assert!(s.bytes.iter().all(|byte| *byte == 0)));
    }
    // SAFETY: The transport fixture serializes this call and owns the fake controller state.
    unsafe { ck_nfc_set_mode(0) };
}
