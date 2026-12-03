// SPDX-License-Identifier: Apache-2.0
//! FIDO SELECT and APDU command envelope over the shared CTAP applet.
use super::{Applet, Request, Response};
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
        self.close(w, p);
        if header.cla == 0x00 {
            return Err(Sw::INS_NOT_SUPPORTED);
        }
        w.wipe_active(p.memory);
        *w = SessionWorkspace::CtapRequest(Request::new());
        fido::begin_message(header)
    }
    #[inline(never)]
    pub fn consume(&mut self, bytes: &[u8], w: &mut SessionWorkspace) -> Result<(), Sw> {
        w.ctap_request().consume(bytes);
        Ok(())
    }
    pub fn finish(
        &mut self,
        header: Header,
        w: &mut SessionWorkspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<u32, Sw> {
        fido::finish_message(header)?;
        self.finish_apdu_command(w, p)?;
        Ok(self.complete(w, p) as u32)
    }
    // Command objects must leave the stack before PQ response initialization.
    #[inline(never)]
    fn finish_apdu_command(
        &mut self,
        w: &mut SessionWorkspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(), Sw> {
        let request = w.ctap_request_with(p.memory);
        // Empty CBOR is a malformed APDU envelope.
        if request.command.is_none() {
            return Err(Sw::WRONG_LENGTH);
        }
        let mut command = request.finish();
        self.dispatch(&mut command, w, p);
        Ok(())
    }
}
