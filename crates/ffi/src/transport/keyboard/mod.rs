// SPDX-License-Identifier: Apache-2.0
//! Main-loop keyboard policy; hardware reset notifications remain in a mailbox.
use self::io::{
    ck_keyboard_io_configured, ck_keyboard_io_epoch, ck_keyboard_io_idle, ck_keyboard_io_send,
};
use crate::entry::{Provider, engine};
use crate::sys::ck_platform_now;
use crate::sys::ck_platform_touched;
#[cfg(feature = "usb-hid")]
use crate::transport::hid::link::ck_hid_busy;
use canokey_core::runtime::keyboard::{Keyboard, Report};
// Only the report can outlive a poll through a controller IN transfer.
static mut REPORT: Report = [0; canokey_protocol::usb::KEYBOARD_PACKET_BYTES];
// Keep LLVM from adding padding to the merged transport globals.
#[cfg_attr(target_os = "none", unsafe(link_section = ".bss.ck_keyboard_session"))]
static mut SESSION: Session = Session::new();
struct Session {
    keyboard: Keyboard,
    epoch: u32,
    pending: bool,
    reset_output: bool,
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
    fn cancel(&mut self, pressed: bool);
    fn sample(&mut self, pressed: bool, now: u32, ready: bool) -> Option<u8>;
    fn usage(&mut self, ch: u8) -> Option<(u8, u8)>;
    // The serialized caller keeps REPORT fixed until the controller completes.
    unsafe fn send(&mut self, report: *const Report, epoch: u32) -> bool;
}

struct Native<'turn, P>(engine::Foreground<'turn, P>);
impl<P: Provider> Io for Native<'_, P> {
    fn contactless(&mut self) -> bool {
        #[cfg(feature = "nfc")]
        // SAFETY: The serialized keyboard loop owns the report and arbitrates with other transports before entering Core.
        return unsafe { crate::transport::nfc::is_nfc() != 0 };
        #[cfg(not(feature = "nfc"))]
        false
    }
    fn web_busy(&mut self) -> bool {
        #[cfg(feature = "usb-webusb")]
        // SAFETY: The serialized keyboard loop owns the report and arbitrates with other transports before entering Core.
        return unsafe { crate::transport::webusb::block_competitor() };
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
        // SAFETY: The serialized keyboard loop owns the report and arbitrates with other transports before entering Core.
        unsafe { ck_keyboard_io_epoch() }
    }
    fn configured(&mut self) -> bool {
        // SAFETY: The serialized keyboard loop owns the report and arbitrates with other transports before entering Core.
        unsafe { ck_keyboard_io_configured() != 0 }
    }
    fn idle(&mut self) -> bool {
        // SAFETY: The serialized keyboard loop owns the report and arbitrates with other transports before entering Core.
        unsafe { ck_keyboard_io_idle() != 0 }
    }
    fn touched(&mut self) -> bool {
        // SAFETY: The serialized keyboard loop owns the report and arbitrates with other transports before entering Core.
        unsafe { ck_platform_touched() != 0 }
    }
    fn now(&mut self) -> u32 {
        // SAFETY: The serialized keyboard loop owns the report and arbitrates with other transports before entering Core.
        unsafe { ck_platform_now() }
    }
    fn cancel(&mut self, pressed: bool) {
        self.0.with_core(|core, p| core.cancel_output(pressed, p));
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
    unsafe fn send(&mut self, report: *const Report, epoch: u32) -> bool {
        // SAFETY: The serialized keyboard loop owns the report and arbitrates with other transports before entering Core.
        unsafe { ck_keyboard_io_send(report, epoch) != 0 }
    }
}

#[inline(never)]
///
/// # Safety
/// Use the installed Provider on the serialized main loop, outside any existing Core borrow.
pub unsafe fn poll_provider<P: Provider>() {
    // SAFETY: The serialized keyboard loop owns the report and arbitrates with other transports before entering Core.
    unsafe {
        engine::Foreground::<P>::enter(|turn| {
            let session = &mut *core::ptr::addr_of_mut!(SESSION);
            session.poll(&mut Native(turn), core::ptr::addr_of_mut!(REPORT));
        });
    }
}

impl Session {
    const fn new() -> Self {
        Self {
            keyboard: Keyboard::new(),
            epoch: 0,
            pending: false,
            reset_output: false,
        }
    }

    /// # Safety
    /// report must stay live and fixed until the endpoint becomes idle or
    /// resets. Only this session may write it, and only after checking idle.
    unsafe fn poll(&mut self, io: &mut impl Io, report: *mut Report) {
        if io.contactless() {
            return;
        }
        let web_busy = io.web_busy();
        let epoch = io.epoch();
        if self.epoch != epoch {
            self.epoch = epoch;
            self.keyboard = Keyboard::new();
            self.pending = false;
            self.reset_output = true;
        }
        if !io.configured() {
            return;
        }
        let keyboard = &mut self.keyboard;
        let idle = io.idle();
        let ch = if web_busy {
            // Only release a key already seen by the host. A queued press
            // must wait for WebUSB to yield without consuming another byte.
            if !keyboard.release_pending() {
                return;
            }
            None
        } else {
            if io.hid_busy() {
                return;
            }
            let pressed = io.touched();
            if self.reset_output {
                io.cancel(pressed);
                self.reset_output = false;
            }
            // Sample touch even while the controller owns the report.
            let now = io.now();
            io.sample(pressed, now, keyboard.ready(idle) && !self.pending)
        };
        if !idle || epoch != io.epoch() {
            return;
        }
        if !self.pending {
            // SAFETY: The previous IN lease ended and the epoch still matches.
            let report = unsafe { &mut *report };
            self.pending = keyboard.prepare(ch, report, |ch| io.usage(ch));
        }
        // SAFETY: The same report storage is retained until completion.
        if self.pending && unsafe { io.send(report, epoch) } {
            keyboard.accepted();
            self.pending = false;
        }
    }
}

pub(crate) mod io;

#[cfg(test)]
mod tests;
