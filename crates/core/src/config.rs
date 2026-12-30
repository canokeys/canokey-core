// SPDX-License-Identifier: Apache-2.0
//! CanoKey product policy shared by GetInfo generation and the applets.
use canokey_platform_api::RequestLimits;

// Standalone CTAP builds without explicit transports keep the USB default.
#[cfg(feature = "ctap")]
pub(crate) const CTAP_NFC_ONLY: bool = cfg!(all(feature = "ctap-nfc", not(feature = "ctap-usb")));

// CTAP 2.3 §§6.4 and 6.11. GetInfo and request admission share this list.
#[cfg(feature = "ctap")]
pub(crate) mod authenticator_config {
    pub const TOGGLE_ALWAYS_UV: u8 = 0x02;
    pub const SET_MIN_PIN: u8 = 0x03;
    pub const ENABLE_LONG_TOUCH_FOR_RESET: u8 = 0x04;
    pub const SUPPORTED: core::ops::RangeInclusive<u8> = if super::CTAP_NFC_ONLY {
        TOGGLE_ALWAYS_UV..=SET_MIN_PIN
    } else {
        TOGGLE_ALWAYS_UV..=ENABLE_LONG_TOUCH_FOR_RESET
    };
}

#[derive(Default)]
pub struct CanoKeyLimits;
impl RequestLimits for CanoKeyLimits {
    const CTAP_REQUEST_MAX_BYTES: usize = 1296;
}

pub type CtapRequestConfig = canokey_ctap::config::RequestConfig<CanoKeyLimits>;
pub const CTAP_MAX_REQUEST: usize = CtapRequestConfig::MAX_MESSAGE_BYTES;
