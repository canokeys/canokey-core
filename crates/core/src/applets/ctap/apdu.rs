// SPDX-License-Identifier: Apache-2.0
//! FIDO SELECT and APDU command envelope over the shared CTAP applet.
use super::{Applet, Link, Response};
use crate::{platform_api::Platform, runtime::workspace::SessionWorkspace};
use canokey_protocol::{
    apdu::{Header, fido},
    response::StatusWord as Sw,
};

// CTAP 2.2 applet selection response for CTAP2-only authenticators.
const VERSION: &[u8] = b"FIDO_2_0";

impl Applet {
    pub fn select(
        &mut self,
        w: &mut SessionWorkspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> u32 {
        self.close(w, p);
        self.response = Response::Constant(VERSION);
        VERSION.len() as u32
    }
    // Share input handling without expanding it into the runtime dispatcher.
    #[inline(never)]
    pub fn begin(
        &mut self,
        header: Header,
        w: &mut SessionWorkspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(), Sw> {
        if header.cla == 0x00 {
            self.close(w, p);
            return Err(Sw::INS_NOT_SUPPORTED);
        }
        self.begin_request(w, p);
        fido::begin_message(header)
    }
    pub fn finish(
        &mut self,
        header: Header,
        w: &mut SessionWorkspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<u32, Sw> {
        fido::finish_message(header)?;
        if !Self::has_request(w) {
            return Err(Sw::WRONG_LENGTH);
        }
        Ok(self.finish_request(Link::Apdu, w, p) as u32)
    }
}
