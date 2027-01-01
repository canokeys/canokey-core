// SPDX-License-Identifier: Apache-2.0
#[cfg(any(feature = "usb-ccid", feature = "usb-hid", feature = "usb-keyboard"))]
mod lock;
#[cfg(feature = "ctap")]
mod pke_scratch;
#[cfg(any(feature = "usb-ccid", feature = "usb-hid", feature = "usb-keyboard"))]
pub(crate) mod usb_io;
#[cfg(any(feature = "usb-ccid", feature = "usb-hid", feature = "usb-keyboard"))]
pub(crate) use lock::{IrqScalar, usb_locked, with_usb_mask};

#[cfg(feature = "usb-ccid")]
pub(crate) mod ccid;
#[cfg(feature = "ctap")]
pub(crate) mod hid;
#[cfg(feature = "usb-keyboard")]
pub(crate) mod keyboard;
#[cfg(feature = "nfc")]
pub(crate) mod nfc;
#[cfg(feature = "usb-device")]
pub(crate) mod usb;
#[cfg(feature = "usb-webusb")]
pub(crate) mod webusb;
