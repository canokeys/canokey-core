// SPDX-License-Identifier: Apache-2.0
//! Shared CTAP session, execution and response backing for all transports.
use super::{Response, Session};
use crate::{platform_api::Platform, runtime::workspace::SessionWorkspace};
use canokey_platform_api::Device as _;
use canokey_protocol::response::StatusWord as Sw;

/// The link whose commands established the current authorization session.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Link {
    Hid,
    Apdu,
}

pub struct Applet {
    pub(super) response: Response,
    pub(super) session: Session,
    link: Link,
}
impl Applet {
    pub const fn new() -> Self {
        Self {
            response: Response::Constant(&[]),
            session: Session::new(),
            link: Link::Hid,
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
    /// Leaving the FIDO card applet ends an APDU session. A HID session does
    /// not depend on card selection and survives.
    pub(crate) fn deselect(
        &mut self,
        w: &mut SessionWorkspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) {
        if self.link == Link::Apdu {
            self.revoke(p);
        }
        self.close(w, p);
    }
    /// Card commands may use the storage stage and digest held by an
    /// unfinished largeBlob upload. Release both, but keep the authorization.
    pub(crate) fn release_shared(
        &mut self,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) {
        self.session.abort_blob(p);
    }
    // Never borrow the response or the shared workspace here. An APDU
    // may still be reading a prepared result during a HID class reset.
    pub(crate) fn revoke(&mut self, p: &mut Platform<'_, impl crate::platform_api::Backends>) {
        self.session.revoke(p);
    }
    pub fn cancel_command(&mut self, w: &mut SessionWorkspace) {
        // GET RESPONSE abandons input chaining while retaining response backing.
        w.cancel_ctap_request();
    }
    #[inline(never)]
    pub(crate) fn begin_request(
        &mut self,
        w: &mut SessionWorkspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) {
        self.close(w, p);
        w.wipe_active(p.memory);
        *w = SessionWorkspace::CtapRequest(super::Request::new());
    }
    #[inline(never)]
    pub fn consume(&mut self, bytes: &[u8], w: &mut SessionWorkspace) -> Result<(), Sw> {
        let SessionWorkspace::CtapRequest(request) = w else {
            return Err(Sw::CONDITIONS_NOT_SATISFIED);
        };
        request.consume(bytes);
        Ok(())
    }
    // Both transports must validate the parser before committing a handoff.
    pub(crate) fn has_request(w: &SessionWorkspace) -> bool {
        matches!(w, SessionWorkspace::CtapRequest(request) if request.command.is_some())
    }
    #[inline(always)]
    pub(crate) fn finish_request(
        &mut self,
        link: Link,
        w: &mut SessionWorkspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> usize {
        // HID and APDU clients never share tokens, agreements or cursors.
        if self.link != link {
            self.revoke(p);
            self.link = link;
        }
        self.finish_command(w, p);
        self.complete(w, p)
    }
    // Drop the decoded command before allocating the PQ initialization frame.
    #[inline(never)]
    fn finish_command(
        &mut self,
        w: &mut SessionWorkspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) {
        let SessionWorkspace::CtapRequest(request) = w else {
            unreachable!() // Both callers checked has_request before committing.
        };
        let mut command = request.finish();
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
    // Keep response preparation scratch off the command execution path.
    #[inline(never)]
    pub(super) fn complete(
        &mut self,
        w: &mut SessionWorkspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> usize {
        self.prepare(w, p);
        self.response.len()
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
    pub fn read(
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
            self.response.read(w, offset, output, p.storage)
        }
    }
    fn prepare(
        &mut self,
        w: &mut SessionWorkspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) {
        // Observe CANCEL queued during a synchronous signature before any
        // resident publication or first reply byte. The common error path
        // aborts staging and closes the stream. Never cancel a completed commit.
        let prepared = match self.response {
            Response::Pending(plan) => super::check_cancel(p.device)
                .and_then(|()| super::pq::Stream::prepare(plan, w, p))
                .and_then(|length| {
                    self.response = Response::Stream(length);
                    super::check_cancel(p.device)
                }),
            Response::Authentication { .. } => super::check_cancel(p.device),
            _ => Ok(()),
        };
        if let Err(error) = self
            .session
            .pending_registration
            .finish(prepared, p.storage)
        {
            self.close(w, p);
            w.wipe_active(p.memory);
            self.session.revoke(p);
            self.response = Response::Error(error);
        } else if self.session.assertion.remaining != 0 {
            // Signing time is not client inactivity. Leave token clocks untouched.
            self.session
                .assertion
                .continuation
                .refresh((), p.device.now());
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
