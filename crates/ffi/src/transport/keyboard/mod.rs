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
static mut KEYBOARD: Keyboard = Keyboard::new();
static mut REPORT: Report = [0; canokey_protocol::usb::KEYBOARD_PACKET_BYTES];
static mut EPOCH: u32 = 0;
static mut PENDING: bool = false;
static mut RESET_OUTPUT: bool = false;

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

struct Native<P>(core::marker::PhantomData<P>);
impl<P: Provider> Io for Native<P> {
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
        // SAFETY: The serialized main loop owns Core, and this call uses the installed Provider.
        unsafe { engine::output_cancel::<P>(pressed) }
    }
    fn sample(&mut self, pressed: bool, now: u32, ready: bool) -> Option<u8> {
        P::with_usb_activity(|| {
            // SAFETY: The serialized main loop owns Core, and this call uses the installed Provider.
            unsafe { engine::output_sample::<P>(pressed, now, ready) }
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
    unsafe { poll(&mut Native::<P>(core::marker::PhantomData)) }
}

unsafe fn poll(io: &mut impl Io) {
    // SAFETY: The serialized keyboard loop owns the report and arbitrates with other transports before entering Core.
    unsafe {
        if io.contactless() {
            return;
        }
        let web_busy = io.web_busy();
        let epoch = io.epoch();
        if EPOCH != epoch {
            EPOCH = epoch;
            KEYBOARD = Keyboard::new();
            PENDING = false;
            RESET_OUTPUT = true;
        }
        if !io.configured() {
            return;
        }
        let keyboard = &*core::ptr::addr_of!(KEYBOARD);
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
            if RESET_OUTPUT {
                io.cancel(pressed);
                RESET_OUTPUT = false;
            }
            // Sample touch even while the controller owns the report.
            let now = io.now();
            io.sample(pressed, now, keyboard.ready(idle) && !PENDING)
        };
        if !idle || epoch != io.epoch() {
            return;
        }
        if !PENDING {
            let report = &mut *core::ptr::addr_of_mut!(REPORT);
            PENDING = keyboard.prepare(ch, report, |ch| io.usage(ch));
        }
        if PENDING && io.send(core::ptr::addr_of!(REPORT), epoch) {
            (&mut *core::ptr::addr_of_mut!(KEYBOARD)).accepted();
            PENDING = false;
        }
    }
}

pub(crate) mod io;

#[cfg(test)]
mod tests;
