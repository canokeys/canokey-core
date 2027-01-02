// SPDX-License-Identifier: Apache-2.0
//! Main-loop keyboard policy; hardware reset notifications remain in a mailbox.
use self::io::{ck_keyboard_io_epoch, ck_keyboard_io_send};
use crate::entry::{Provider, engine};
use crate::sys::ck_platform_touched;
#[cfg(feature = "usb-hid")]
use crate::transport::hid::link::ck_hid_busy;
use crate::transport::usb_io;
use canokey_core::runtime::keyboard::{Report, press};
// Keep LLVM from adding padding to the merged transport globals.
#[cfg_attr(target_os = "none", unsafe(link_section = ".bss.ck_keyboard_session"))]
static mut SESSION: Session = Session::new();
struct Session {
    report: Report,
    epoch: u32,
    pending: bool,
}

trait Io {
    fn contactless(&mut self) -> bool;
    fn web_busy(&mut self) -> bool;
    fn hid_busy(&mut self) -> bool;
    fn epoch(&mut self) -> u32;
    fn configured(&mut self) -> bool;
    fn idle(&mut self) -> bool;
    fn touched(&mut self) -> bool;
    fn now(&mut self) -> u32;
    fn sample(&mut self, pressed: bool, now: u32, ready: bool) -> Option<u8>;
    fn usage(&mut self, ch: u8) -> Option<(u8, u8)>;
    fn send(&mut self, report: &Report, epoch: u32) -> bool;
}

struct Native<'turn, P>(engine::Foreground<'turn, P>);
impl<P: Provider> Io for Native<'_, P> {
    fn contactless(&mut self) -> bool {
        #[cfg(feature = "nfc")]
        return crate::transport::nfc::is_nfc() != 0;
        #[cfg(not(feature = "nfc"))]
        false
    }
    fn web_busy(&mut self) -> bool {
        #[cfg(feature = "usb-webusb")]
        return crate::transport::webusb::blocks_keyboard();
        #[cfg(not(feature = "usb-webusb"))]
        false
    }
    fn hid_busy(&mut self) -> bool {
        #[cfg(feature = "usb-hid")]
        // SAFETY: The serialized keyboard loop owns the report and arbitrates with other transports before entering Core.
        return unsafe { ck_hid_busy() != 0 };
        #[cfg(not(feature = "usb-hid"))]
        false
    }
    fn epoch(&mut self) -> u32 {
        ck_keyboard_io_epoch()
    }
    fn configured(&mut self) -> bool {
        usb_io::configured()
    }
    fn idle(&mut self) -> bool {
        usb_io::tx_idle(canokey_protocol::usb::EP_KEYBOARD_IN)
    }
    fn touched(&mut self) -> bool {
        // SAFETY: The serialized keyboard loop owns the report and arbitrates with other transports before entering Core.
        unsafe { ck_platform_touched() != 0 }
    }
    fn now(&mut self) -> u32 {
        usb_io::now()
    }
    fn sample(&mut self, pressed: bool, now: u32, ready: bool) -> Option<u8> {
        P::with_usb_activity(|| {
            self.0
                .with_core(|core, p| core.sample_output(pressed, now, ready, p))
        })
    }
    fn usage(&mut self, ch: u8) -> Option<(u8, u8)> {
        engine::keyboard_usage::<P>(ch)
    }
    fn send(&mut self, report: &Report, epoch: u32) -> bool {
        ck_keyboard_io_send(report, epoch)
    }
}

/// Drop old keystrokes before a newly configured CCID command can enqueue
/// output. Global cleanup already inhibits output in Core. A keyboard-only
/// reset must also cancel the remaining text without touching card state.
///
/// # Safety
/// Run on the installed foreground outside keyboard polling and Core.
pub(crate) unsafe fn service_reset<P: Provider>() {
    // SAFETY: This is the only foreground session loan during reset.
    let session = unsafe { &mut *core::ptr::addr_of_mut!(SESSION) };
    if session.synchronize(ck_keyboard_io_epoch()) && !super::usb::global_reset_pending() {
        // SAFETY: No application or foreground turn is live during service.
        unsafe {
            engine::Foreground::<P>::enter(|mut turn| {
                turn.with_core(|core, p| core.cancel_output(true, p));
            });
        }
    }
}

#[inline(never)]
/// # Safety
/// Use the installed Provider on the serialized main loop, outside any existing Core borrow.
pub unsafe fn poll_provider<P: Provider>() {
    // SAFETY: The serialized keyboard loop owns the report and arbitrates with other transports before entering Core.
    unsafe {
        engine::Foreground::<P>::enter(|turn| {
            let session = &mut *core::ptr::addr_of_mut!(SESSION);
            session.poll(&mut Native(turn));
            super::usb::keyboard_idle();
        });
    }
}

impl Session {
    const fn new() -> Self {
        Self {
            report: [0; canokey_protocol::usb::KEYBOARD_PACKET_BYTES],
            epoch: 0,
            pending: false,
        }
    }

    fn synchronize(&mut self, epoch: u32) -> bool {
        if self.epoch == epoch {
            return false;
        }
        *self = Self {
            epoch,
            ..Self::new()
        };
        true
    }

    fn poll(&mut self, io: &mut impl Io) {
        if io.contactless() || !io.configured() || io.web_busy() || io.hid_busy() {
            return;
        }
        let epoch = self.epoch;
        if epoch != io.epoch() {
            return;
        }
        let idle = io.idle();
        let pressed = io.touched();
        // Sample touch even while the controller owns the previous pair.
        let now = io.now();
        let ch = io.sample(pressed, now, idle && !self.pending);
        if !idle || epoch != io.epoch() {
            return;
        }
        if !self.pending {
            self.pending = press(ch, &mut self.report, |ch| io.usage(ch));
        }
        if self.pending && io.send(&self.report, epoch) {
            self.report.fill(0);
            self.pending = false;
        }
    }
}

pub(crate) mod io;

#[cfg(test)]
mod tests;
