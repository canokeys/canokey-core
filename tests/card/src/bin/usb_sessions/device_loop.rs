// SPDX-License-Identifier: Apache-2.0
//! Drive the firmware loop from board callbacks. Only the firmware may service
//! the USB lifecycle or poll classes in this process.
use super::*;
use canokey_ffi::entry::{FirmwareProvider, device};
use canokey_platform_api::StorageError;
use std::cell::Cell;

impl FirmwareProvider for Fake {
    unsafe fn storage_mount() -> Result<(), StorageError> {
        Ok(())
    }
    unsafe fn storage_format() -> Result<(), StorageError> {
        panic!("test card is already provisioned")
    }
    unsafe fn sample_presence() {
        transport::presence_sample();
    }
}

pub(super) fn run(bus_reset: bool) -> ! {
    STEP.set(Step::Reconfigure { bus_reset });
    engine::mark_initialized::<Fake>().unwrap();
    hw(|h| h.masked = 0);
    // SAFETY: This process owns the installed Provider and runs one device loop.
    unsafe { device::main::<Fake>() }
}

#[unsafe(no_mangle)]
extern "C" fn ck_board_prepare() {}
#[unsafe(no_mangle)]
extern "C" fn ck_board_clock(_: u8) {}
#[unsafe(no_mangle)]
extern "C" fn ck_board_crypto_check(_: u8) -> u32 {
    0
}
#[unsafe(no_mangle)]
extern "C" fn ck_platform_led(_: u8) {}
#[unsafe(no_mangle)]
extern "C" fn ck_platform_touched() -> u8 {
    0
}
#[unsafe(no_mangle)]
extern "C" fn ck_board_stack_paint() {}

#[unsafe(no_mangle)]
extern "C" fn ck_board_usb_ready() -> u8 {
    if hw(|h| h.address == 0) {
        let mask = ck_usb_dcd_lock();
        lifecycle_irq::reconfigure(true);
        ck_usb_dcd_unlock(mask);
    }
    u8::from(hw(|h| h.ready))
}

#[derive(Clone, Copy)]
enum Step {
    Reconfigure { bus_reset: bool },
    CheckRearm([usize; 4]),
    CheckReply,
}

thread_local! {
    static STEP: Cell<Step> = const { Cell::new(Step::Reconfigure { bus_reset: false }) };
}

// Inject host events between successive passes through the operating loop.
// Observe the response before any host helper can poll on the device's behalf.
#[unsafe(no_mangle)]
extern "C" fn ck_board_stack_report() {
    let mask = ck_usb_dcd_lock();
    match STEP.get() {
        Step::Reconfigure { bus_reset } => {
            assert!(hw(|h| h.ready));
            STEP.set(Step::CheckRearm(hw(|h| h.receives)));
            lifecycle_irq::reconfigure(bus_reset);
        }
        Step::CheckRearm(before) => {
            assert!(
                hw(|h| h.ready),
                "USB still gated after reset or reconfiguration"
            );
            // HID also requests reception during its normal idle poll.
            for ep in usb_wire::EP_KEYBOARD..=usb_wire::EP_CCID {
                let i = endpoint(ep);
                assert!(
                    hw(|h| h.receives[i]) > before[i],
                    "OUT {ep:#04x} not rearmed"
                );
            }
            let request = ccid_request(ccid_wire::SLOT_STATUS, &[], next_sequence());
            assert_eq!(out(usb_wire::EP_CCID, &request), 0);
            STEP.set(Step::CheckReply);
        }
        Step::CheckReply => {
            assert!(pending(usb_wire::EP_CCID));
            let reply = packet(usb_wire::EP_CCID);
            assert_eq!(reply[0], ccid_wire::STATUS);
            assert_eq!(reply[ccid_wire::SEQUENCE_OFFSET], sequence());
            complete(usb_wire::EP_CCID_IN);
            // The firmware entrypoint never returns. End this isolated CTest case.
            std::process::exit(0);
        }
    }
    ck_usb_dcd_unlock(mask);
}
