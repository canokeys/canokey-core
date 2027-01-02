// SPDX-License-Identifier: Apache-2.0
//! Serialized main-loop boundary; USB interrupts never access HID or CORE.
use super::{Report, Turn};
use crate::entry::{Provider, engine::Foreground};
#[cfg(feature = "usb-ccid")]
use crate::transport::ccid::ck_ccid_idle;
use crate::transport::pke_scratch::{self as pke, PkeLease};
use canokey_core::runtime::{
    ctaphid::{Scratch, Transport},
    engine::HidLease,
};
use canokey_platform_api::Device;
use canokey_protocol::ctaphid::Error;

crate::lazy_state!(
    HID,
    HID_READY,
    Transport,
    Transport::new(),
    initialize_hid,
    with_hid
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
struct RequestScratch<'turn, P> {
    turn: Foreground<'turn, P>,
    lease: &'turn mut PkeLease,
}

impl<P: Provider> RequestScratch<'_, P> {
    #[cfg(feature = "usb-hid")]
    fn executing<R>(&mut self, cid: u32, run: impl FnOnce(&mut Foreground<'_, P>) -> R) -> R {
        // SAFETY: The command owns the Provider turn without a live LINK
        // borrow. This nested turn only manages execution and cannot poll.
        unsafe { Turn::enter(|link| link.executing(cid, || run(&mut self.turn))) }
    }

    #[cfg(not(feature = "usb-hid"))]
    fn executing<R>(&mut self, cid: u32, run: impl FnOnce(&mut Foreground<'_, P>) -> R) -> R {
        // SAFETY: The foreground owns the HID operation. Progress only
        // services the link and cannot reenter this adapter.
        unsafe { ck_hid_execution_begin(cid) };
        let result = run(&mut self.turn);
        // SAFETY: The operation returned and released its Core loan.
        unsafe { ck_hid_execution_end() };
        result
    }
}
// The backend owns only PKE bookkeeping, never a slice into hardware memory.
// Keep this byte out of LLVM's merged transport globals, whose padding otherwise
// grows when the HID helper exports become internal Rust functions.
#[cfg_attr(target_os = "none", unsafe(link_section = ".bss.ck_hid_pke_lease"))]
static mut PKE_LEASE: PkeLease = PkeLease::new();
impl<P: Provider> Scratch for RequestScratch<'_, P> {
    type Limits = canokey_core::config::CanoKeyLimits;
    fn webauthn_enabled(&mut self) -> bool {
        self.turn
            .with_core(|core, p| core.router().webauthn_enabled(p.storage))
    }
    fn capacity(&self) -> usize {
        pke::capacity::<P>()
    }
    fn begin(&mut self, use_pke: bool, preserve_context: bool) -> Result<(), Error> {
        if preserve_context {
            return Ok(());
        }
        // One poll can retire a reply and start a new command. Recheck all
        // owners under one USB mask before borrowing Core or staging.
        // SAFETY: This foreground turn holds no CCID or Core borrow.
        let ccid_idle = || unsafe { ck_ccid_idle() != 0 };
        #[cfg(feature = "usb-ccid")]
        let available = crate::transport::usb_locked(|| {
            #[cfg(feature = "usb-webusb")]
            if !crate::transport::webusb::allows_hid() {
                return false;
            }
            ccid_idle()
        });
        #[cfg(not(feature = "usb-ccid"))]
        let available = ccid_idle();
        if !available {
            return Err(Error::Busy);
        }
        if use_pke && !self.lease.acquire::<P>() {
            return Err(Error::Busy);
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
    fn begin_request(&mut self) -> Result<HidLease, Error> {
        self.turn
            .with_core(|core, p| core.begin_ctap(p))
            .ok_or(Error::Busy)
    }
    fn consume_request(&mut self, lease: &HidLease, bytes: &[u8]) -> Result<(), Error> {
        self.turn
            .with_core(|core, _| core.consume_hid_request(lease, bytes))
            .map_err(|_| Error::Other)
    }
    fn finish_request(&mut self, lease: &HidLease, cid: u32) -> Result<usize, Error> {
        self.executing(cid, |turn| {
            P::with_usb_activity(|| turn.with_core(|core, p| core.finish_hid_request(lease, p)))
        })
        .map_err(|_| Error::Other)
    }
    #[inline(never)]
    fn wink(&mut self, cid: u32) {
        self.executing(cid, |_| P::with_platform(|p| p.device.wink()));
    }
    fn read_response(
        &mut self,
        lease: &HidLease,
        offset: usize,
        out: &mut [u8],
    ) -> Result<(), Error> {
        P::with_usb_activity(|| {
            self.turn
                .with_core(|core, p| core.read_ctap(lease, offset, out, p))
                .map_err(|_| Error::Other)
        })
    }
    fn close_response(&mut self, lease: HidLease) {
        self.turn.with_core(|core, p| core.close_ctap(lease, p));
    }
    fn close(&mut self) {
        self.lease.close::<P>();
    }
}

impl<P: Provider> Turn<P> {
    // The whole turn is borrowed until the command returns. Progress may
    // borrow LINK, but cannot acquire HID, Core or the staging lease.
    #[inline]
    fn with_command<R>(
        &mut self,
        run: impl FnOnce(&mut Transport, &mut RequestScratch<'_, P>) -> R,
    ) -> R {
        // SAFETY: A Provider turn is entered only by the serialized owner,
        // with no command or Core borrow. Neither loan escapes this scope.
        unsafe {
            Foreground::<P>::enter(|turn| {
                let mut scratch = RequestScratch {
                    turn,
                    lease: &mut *core::ptr::addr_of_mut!(PKE_LEASE),
                };
                with_hid(|hid| run(hid, &mut scratch))
            })
        }
    }
}

/// # Safety
/// Use the installed Provider on the serialized main loop, outside any existing
/// command, link or Core borrow. Return staging leases to their original Provider.
pub unsafe fn reset<P: Provider>() {
    // SAFETY: The caller owns command processing for the installed Provider.
    unsafe { Turn::<P>::enter(reset_hid) }
}

#[inline(never)]
pub(super) fn reset_hid<P: Provider>(turn: &mut Turn<P>) {
    turn.with_command(|hid, scratch| {
        #[cfg(feature = "usb-device")]
        scratch.turn.with_core(|core, p| core.reset_hid(p));
        #[cfg(not(feature = "usb-device"))]
        scratch.turn.with_core(|core, p| core.reset(p));
        hid.reset(scratch);
    });
}

/// Bit 0 indicates output and bit 1 holds the shared session through RX and
/// final TX completion.
///
/// # Safety
/// Use the installed Provider on the serialized main loop, outside any existing
/// command, link or Core borrow. Input must be null or a readable full report.
/// Output must be a distinct, initialized report released by USB IN. The caller
/// owns both buffers and has exclusive write access to output during this call.
pub unsafe fn poll<P: Provider>(
    input: *const [u8; 64],
    received: u32,
    now: u32,
    output: *mut [u8; 64],
) -> u8 {
    // SAFETY: The public pointer boundary requires distinct full reports and
    // exclusive command execution. Internal link polling already has both.
    unsafe {
        Turn::<P>::enter(|turn| poll_report(turn, input.as_ref(), received, now, &mut *output))
    }
}

#[inline(never)]
pub(super) fn poll_report<P: Provider>(
    turn: &mut Turn<P>,
    input: Option<&Report>,
    received: u32,
    now: u32,
    out: &mut Report,
) -> u8 {
    turn.with_command(|hid, scratch| {
        hid.completed(scratch);
        let produced = input.is_some_and(|input| hid.receive(input, received, out, scratch))
            || hid.timeout(now, out, scratch)
            || hid.transmit(out, scratch);
        u8::from(produced) | (u8::from(hid.active()) << 1)
    })
}
