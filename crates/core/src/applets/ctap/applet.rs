// SPDX-License-Identifier: Apache-2.0
//! Shared CTAP session, execution and response backing for all transports.
use super::{Response, Session};
use crate::{platform_api::Platform, runtime::workspace::SessionWorkspace};
use canokey_protocol::response::StatusWord as Sw;

pub struct Applet {
    pub(super) response: Response,
    pub(super) session: Session,
}
impl Applet {
    pub const fn new() -> Self {
        Self {
            response: Response::Constant(&[]),
            session: Session::new(),
        }
    }
    #[cfg(feature = "pass")]
    pub(crate) fn take_presence_attempt(&mut self) -> bool {
        self.session.presence.take_attempt()
    }
    #[cfg(feature = "admin")]
    pub(crate) fn reset_persistent(
        &mut self,
        w: &mut SessionWorkspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(), super::Status> {
        self.close(w, p);
        self.session.reset_persistent(p)
    }
    pub fn install(
        &mut self,
        _p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(), Sw> {
        self.session.install();
        Ok(())
    }
    pub fn response_preemptable(&self) -> bool {
        // Responses longer than 256 bytes and attestation responses
        // backed by a certificate source may be preempted between APDU chunks.
        self.response.len() > 256
            || matches!(
                self.response,
                Response::Authentication {
                    certificate: Some(_),
                    ..
                }
            )
    }
    pub fn reset(
        &mut self,
        w: &mut SessionWorkspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) {
        self.session.abort_blob(p);
        self.session.reset(p.memory);
        self.close(w, p);
    }
    pub fn cancel_command(&mut self, w: &mut SessionWorkspace) {
        // GET RESPONSE abandons input chaining while retaining response backing.
        w.cancel_ctap_request();
    }
    pub(crate) fn finish_hid(
        &mut self,
        w: &mut SessionWorkspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> usize {
        self.finish_hid_command(w, p);
        self.complete(w, p)
    }
    #[inline(never)]
    fn finish_hid_command(
        &mut self,
        w: &mut SessionWorkspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) {
        let mut command = w.ctap_request_with(p.memory).finish();
        self.dispatch(&mut command, w, p);
    }
    pub(super) fn dispatch(
        &mut self,
        command: &mut Result<super::Command, super::Status>,
        w: &mut SessionWorkspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) {
        self.response = self.session.execute(command, w, p);
    }
    pub fn execute(
        &mut self,
        command: &mut Result<super::Command, super::Status>,
        w: &mut SessionWorkspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> usize {
        self.dispatch(command, w, p);
        self.complete(w, p)
    }
    pub(super) fn complete(
        &mut self,
        w: &mut SessionWorkspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> usize {
        self.prepare(w, p);
        self.response.len()
    }
    pub fn read(
        &mut self,
        offset: usize,
        output: &mut [u8],
        w: &mut SessionWorkspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(), Sw> {
        self.read_payload(offset, output, w, p)
    }
    pub fn read_apdu(
        &mut self,
        offset: usize,
        output: &mut [u8],
        w: &mut SessionWorkspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<usize, Sw> {
        let n = self.response.apdu_chunk(output.len());
        self.read(offset, &mut output[..n], w, p)?;
        Ok(n)
    }
    fn read_payload(
        &mut self,
        offset: usize,
        output: &mut [u8],
        w: &mut SessionWorkspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(), Sw> {
        if matches!(self.response, Response::Stream(_)) {
            let Some(mut stream) = w.ctap_stream() else {
                return Err(Sw::UNABLE_TO_PROCESS);
            };
            stream.read(offset, output, p)
        } else {
            self.response
                .read(&mut w.classic_with(p.memory), offset, output, p.storage)
        }
    }
    fn prepare(
        &mut self,
        w: &mut SessionWorkspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) {
        let prepared = if let Response::Pending(plan) = self.response {
            // Request/Command frames have returned. Only this staged record
            // capability survives until public hashing/signing/reopen succeeds.
            super::pq::Stream::prepare(plan, w, p).map(|length| {
                self.response = Response::Stream(length);
            })
        } else {
            Ok(())
        };
        if let Err(error) = self
            .session
            .pending_registration
            .finish(prepared, p.storage)
        {
            self.close(w, p);
            w.wipe_active(p.memory);
            self.session.reset(p.memory);
            self.response = Response::Error(error);
        }
    }
    pub fn close(
        &mut self,
        w: &mut SessionWorkspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) {
        let staged = self.session.pending_registration.abort(p.storage);
        if let Some(mut stream) = w.ctap_stream() {
            stream.close(p);
        } else if staged || matches!(self.response, Response::Pending(_)) {
            // A deferred response still keeps its seed in classic input until
            // prepare transfers it. Closing before that transfer must erase it.
            w.wipe_active(p.memory);
        }

        self.response = Response::Constant(&[]);
    }
}

impl Default for Applet {
    fn default() -> Self {
        Self::new()
    }
}
