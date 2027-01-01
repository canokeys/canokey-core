// SPDX-License-Identifier: Apache-2.0
//! Serialized main-loop boundary; USB interrupts never access HID or CORE.
#[cfg(feature = "usb-hid")]
use super::link::{ck_hid_execution_begin, ck_hid_execution_end};
use crate::entry::{Provider, engine};
#[cfg(feature = "usb-ccid")]
use crate::transport::ccid::ck_ccid_idle;
use crate::transport::pke_scratch::{self as pke, PkeLease};
use canokey_core::runtime::ctaphid::{Scratch, Transport};
use canokey_platform_api::Device;
use canokey_protocol::ctaphid::Error;

crate::lazy_state!(
    HID,
    HID_READY,
    Transport,
    Transport::new(),
    initialize_hid,
    hid
);
unsafe extern "C" {
    #[cfg(not(feature = "usb-ccid"))]
    fn ck_ccid_idle() -> u8;
    #[cfg(not(feature = "usb-hid"))]
    fn ck_hid_execution_begin(cid: u32);
    #[cfg(not(feature = "usb-hid"))]
    fn ck_hid_execution_end();
}
// Only serialized poll/reset constructs this adapter. Its callbacks may service
// disjoint IRQ mailboxes but must never recursively enter the shared Core.
struct RequestScratch<P>(core::marker::PhantomData<P>);
// The backend owns only PKE bookkeeping, never a slice into hardware memory.
// Keep this byte out of LLVM's merged transport globals, whose padding otherwise
// grows when the HID helper exports become internal Rust functions.
#[cfg_attr(target_os = "none", unsafe(link_section = ".bss.ck_hid_pke_lease"))]
static mut PKE_LEASE: PkeLease = PkeLease::new();
impl<P: Provider> Scratch for RequestScratch<P> {
    type Limits = canokey_core::config::CanoKeyLimits;
    fn webauthn_enabled(&mut self) -> bool {
        // SAFETY: The serialized HID main loop owns Core during admission.
        unsafe { engine::with_core::<P, _>(|core, p| core.router().webauthn_enabled(p.storage)) }
    }
    fn capacity(&self) -> usize {
        pke::capacity::<P>()
    }
    fn begin(&mut self, use_pke: bool, preserve_context: bool) -> Result<(), Error> {
        if preserve_context {
            return Ok(());
        }
        // SAFETY: The serialized main loop owns Core, and this call uses the installed Provider.
        unsafe {
            if ck_ccid_idle() == 0 {
                return Err(Error::Busy);
            }
            // Borrow execution without revoking the retained APDU context.
            engine::with_core::<P, _>(|core, p| core.begin_ctap(p));
            if use_pke {
                // Transport admission has excluded retained native output.
                if !(&mut *core::ptr::addr_of_mut!(PKE_LEASE)).acquire::<P>() {
                    return Err(Error::Busy);
                }
            }
        }
        Ok(())
    }
    fn write(&mut self, offset: usize, bytes: &[u8]) -> Result<(), Error> {
        if pke::write::<P>(offset, bytes) {
            Ok(())
        } else {
            Err(Error::Other)
        }
    }
    fn read(&mut self, offset: usize, bytes: &mut [u8]) -> Result<(), Error> {
        if pke::read::<P>(offset, bytes) {
            Ok(())
        } else {
            Err(Error::Other)
        }
    }
    fn begin_request(&mut self) {
        // SAFETY: The serialized main loop owns Core, and this call uses the installed Provider.
        unsafe { engine::with_core::<P, _>(|core, p| core.begin_hid_request(p)) };
    }
    fn consume_request(&mut self, bytes: &[u8]) {
        // SAFETY: The serialized main loop owns Core, and this call uses the installed Provider.
        unsafe { engine::with_core::<P, _>(|core, _| core.consume_hid_request(bytes)) };
    }
    fn finish_request(&mut self, cid: u32) -> usize {
        // SAFETY: The serialized main loop owns Core, and this call uses the installed Provider.
        unsafe { ck_hid_execution_begin(cid) };
        let length = P::with_usb_activity(|| {
            // SAFETY: The serialized main loop owns Core, and this call uses the installed Provider.
            unsafe { engine::with_core::<P, _>(|core, p| core.finish_hid_request(p)) }
        });
        // SAFETY: The serialized main loop owns Core, and this call uses the installed Provider.
        unsafe { ck_hid_execution_end() };
        length
    }
    #[inline(never)]
    fn wink(&mut self, cid: u32) {
        // SAFETY: The serialized main loop owns Core, and this call uses the installed Provider.
        unsafe { ck_hid_execution_begin(cid) };
        P::with_platform(|p| p.device.wink());
        // SAFETY: The serialized main loop owns Core, and this call uses the installed Provider.
        unsafe { ck_hid_execution_end() };
    }
    fn read_response(&mut self, offset: usize, out: &mut [u8]) -> Result<(), Error> {
        P::with_usb_activity(|| {
            // SAFETY: The serialized main loop owns Core, and this call uses the installed Provider.
            unsafe { engine::with_core::<P, _>(|core, p| core.read_ctap(offset, out, p)) }
                .map_err(|_| Error::Other)
        })
    }
    fn close_response(&mut self) {
        // SAFETY: The serialized main loop owns Core, and this call uses the installed Provider.
        unsafe { engine::with_core::<P, _>(|core, p| core.close_ctap(p)) };
    }
    fn close(&mut self) {
        // SAFETY: The serialized main loop owns Core, and this call uses the installed Provider.
        unsafe {
            (&mut *core::ptr::addr_of_mut!(PKE_LEASE)).close::<P>();
        }
    }
}
#[inline(never)]
///
/// # Safety
/// Use the installed Provider on the serialized main loop, outside any existing Core borrow.
/// Return any active staging lease to the same Provider that acquired it.
pub unsafe fn reset<P: Provider>() {
    // SAFETY: The serialized main loop owns Core, and this call uses the installed Provider.
    unsafe {
        hid().reset(&mut RequestScratch::<P>(core::marker::PhantomData));
        #[cfg(feature = "usb-device")]
        engine::with_core::<P, _>(|core, p| core.reset_hid(p));
        #[cfg(not(feature = "usb-device"))]
        engine::reset::<P>();
    }
}
/// input is null or one full report; output is a distinct writable report.
/// Called only when the previous USB IN report has completed. Bit 0 indicates
/// output and bit 1 holds the shared session through RX and final TX completion.
#[inline(never)]
///
/// # Safety
/// Use the installed Provider on the serialized main loop, outside any existing Core borrow.
/// The caller owns the HID framing session and report buffers for the duration of the call.
pub unsafe fn poll<P: Provider>(
    input: *const [u8; 64],
    received: u32,
    now: u32,
    output: *mut [u8; 64],
) -> u8 {
    // SAFETY: The serialized main loop owns Core, and this call uses the installed Provider.
    unsafe {
        let hid = hid();
        let out = &mut *output;
        let mut scratch = RequestScratch::<P>(core::marker::PhantomData);
        hid.completed(&mut scratch);
        let produced = if let Some(input) = input.as_ref() {
            hid.receive(input, received, out, &mut scratch)
        } else {
            false
        };
        let produced =
            produced || hid.timeout(now, out, &mut scratch) || hid.transmit(out, &mut scratch);
        u8::from(produced) | (u8::from(hid.active()) << 1)
    }
}
