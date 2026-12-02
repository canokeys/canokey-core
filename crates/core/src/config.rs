// SPDX-License-Identifier: Apache-2.0
//! CanoKey product request policy; shared protocol code has no product budget.
use canokey_platform_api::RequestLimits;

#[derive(Default)]
pub struct CanoKeyLimits;
impl RequestLimits for CanoKeyLimits {
    const CTAP_REQUEST_MAX_BYTES: usize = 1296;
    const NATIVE_MSG_MAX_BYTES: usize = 1296;
}

pub type CtapRequestConfig = canokey_ctap::config::RequestConfig<CanoKeyLimits>;
pub const CTAP_MAX_REQUEST: usize = CtapRequestConfig::MAX_MESSAGE_BYTES;
