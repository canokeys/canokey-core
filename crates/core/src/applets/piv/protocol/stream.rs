// SPDX-License-Identifier: Apache-2.0
//! Streaming crypto and shared-workspace transitions.
use super::*;
use crate::platform_api::StreamOperation;
use crate::platform_api::alg;
use crate::runtime::workspace::SessionWorkspace;

fn abort_stream(
    a: u8,
    s: &mut crate::platform_api::CryptoScratch,
    p: &mut Platform<'_, impl crate::platform_api::Backends>,
) {
    let _ = p.crypto.stream(StreamOperation::Abort, a, s, &[], &mut []);
    p.memory.wipe(s.bytes_mut());
}

impl Piv {
    pub fn select(
        &mut self,
        w: &mut SessionWorkspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<u32, Sw> {
        // Reselecting the active applet normally skips installation.
        if self.needs_reload {
            self.install(p)?;
        }
        self.select_classic(&mut w.classic_with(p.memory), p)
    }
    pub fn reset(
        &mut self,
        w: &mut SessionWorkspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) {
        self.close(w, p);
        self.reset_classic(&mut w.classic_with(p.memory), p);
    }
    pub fn cancel(
        &mut self,
        w: &mut SessionWorkspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) {
        if matches!(self.request, Request::None) {
            return;
        }
        if let Request::Stream(a) = self.request {
            if let SessionWorkspace::Stream(s) = w {
                abort_stream(a, s, p);
            }
            self.request = Request::None;
            self.auth_clear(p);
        }
        self.cancel_classic(&mut w.classic_with(p.memory), p);
    }
    // Share input handling without expanding it into the runtime dispatcher.
    #[inline(never)]
    pub fn begin(
        &mut self,
        h: Header,
        w: &mut SessionWorkspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(), Sw> {
        if self.needs_reload {
            return Err(Sw::UNABLE_TO_PROCESS);
        }
        if h.ins == INS_GENERAL_AUTHENTICATE && h.p2 != reference::MANAGEMENT {
            let edwards_stream = h.p1 == wire_alg::EDDSA_STREAM && self.config[0] != 0;
            let mut a = if edwards_stream {
                alg::ED25519
            } else {
                repo::algorithm(h.p1, &self.config).map_err(|_| Sw::WRONG_P1P2)?
            };
            if edwards_stream || repo::pq(a) || (a == alg::SM2 && h.chained()) {
                if self.agreement.is_some() {
                    self.clear_agreement(&mut w.classic_with(p.memory), p);
                }
                self.stream_phase = StreamPhase::Identity;
                self.sm2_id_used = 0;
                self.sm2_id.fill(0);
                let id = repo::ordinary_slot(h.p2)?;
                let mut m = [0; repo::META];
                repo::read_meta(id, p, &mut m)?;
                if m[repo::ORIGIN] == 0 {
                    return Err(Sw::CONDITIONS_NOT_SATISFIED);
                }
                if edwards_stream && repo::edwards(m[repo::ALGORITHM]) {
                    a = m[repo::ALGORITHM];
                } else if m[repo::ALGORITHM] != a {
                    return Err(Sw::WRONG_P1P2);
                }
                // Reject unauthorized input before initializing private crypto.
                // A gesture belongs only to a complete, validated request.
                self.check_private(m[repo::PIN_POLICY])?;
                self.stream_pin_policy = m[repo::PIN_POLICY];
                self.stream_touch_policy = m[repo::TOUCH_POLICY];
                self.auth_clear(p);
                // Changing the workspace variant destroys classic key/input
                // backing; initialize the stream only after the transition.
                let s = w.stream_with(p.memory);
                let operation = if crate::platform_api::mlkem::parameters(a).is_some() {
                    StreamOperation::DecapsulateInit
                } else if crate::platform_api::mldsa::parameters(a).is_some() {
                    StreamOperation::MldsaSignInit
                } else {
                    StreamOperation::SignInit
                };
                let r = super::init_stream(id, a, operation, s, p);
                if r.is_err() {
                    abort_stream(a, s, p);
                }
                r?;
                self.ga = Ga::new();
                self.request = Request::Stream(a);
                self.memory(0);
                return Ok(());
            }
        }
        self.begin_classic(h, &mut w.classic_with(p.memory), p)
    }
    #[inline(never)]
    pub fn consume(
        &mut self,
        b: &[u8],
        w: &mut SessionWorkspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(), Sw> {
        if let Request::Stream(a) = self.request {
            let SessionWorkspace::Stream(s) = w else {
                return Err(Sw::UNABLE_TO_PROCESS);
            };
            let kem = crate::platform_api::mlkem::parameters(a);
            let dsa = crate::platform_api::mldsa::parameters(a).is_some();
            // Only the optional SM2 identity is retained in applet state.
            self.ga.events(b, &mut |tag, length, bytes| {
                if let Some(n) = length {
                    match tag {
                        ga_tag::WITNESS
                            if a == alg::SM2
                                && self.stream_phase == StreamPhase::Identity
                                && self.sm2_id_used == 0
                                && n > 0
                                && n <= limits::SM2_ID_MAX => {}
                        ga_tag::RESPONSE
                            if self.stream_phase == StreamPhase::Identity && n == 0 =>
                        {
                            self.stream_phase = StreamPhase::ResponseTag;
                        }
                        ga_tag::KEM_CIPHERTEXT | ga_tag::MLDSA_MU
                            if self.stream_phase == StreamPhase::ResponseTag
                                && (if tag == ga_tag::KEM_CIPHERTEXT {
                                    kem.is_some_and(|params| n == params.ciphertext_bytes)
                                } else {
                                    dsa && n == crate::platform_api::mldsa::MU_BYTES
                                }) =>
                        {
                            self.stream_phase = StreamPhase::Payload;
                        }
                        ga_tag::CHALLENGE | ga_tag::MLDSA_CONTEXT
                            if kem.is_none()
                                && (if tag == ga_tag::MLDSA_CONTEXT {
                                    dsa && self.stream_phase == StreamPhase::ResponseTag
                                        && n <= u8::MAX.into()
                                } else {
                                    matches!(
                                        self.stream_phase,
                                        StreamPhase::ResponseTag | StreamPhase::Context
                                    )
                                }) =>
                        {
                            let context = tag == ga_tag::MLDSA_CONTEXT;
                            if dsa && self.stream_phase == StreamPhase::ResponseTag {
                                p.crypto
                                    .stream(
                                        StreamOperation::SignUpdate,
                                        a,
                                        s,
                                        &[if context { n as u8 } else { 0 }],
                                        &mut [],
                                    )
                                    .map_err(|_| Sw::UNABLE_TO_PROCESS)?;
                            } else if a == alg::SM2 {
                                p.crypto
                                    .stream(
                                        StreamOperation::Sm2Identity,
                                        a,
                                        s,
                                        &self.sm2_id[..self.sm2_id_used],
                                        &mut [],
                                    )
                                    .map_err(|_| Sw::UNABLE_TO_PROCESS)?;
                            }
                            self.stream_phase = if context {
                                StreamPhase::Context
                            } else {
                                StreamPhase::Payload
                            };
                        }
                        _ => return Err(Sw::WRONG_DATA),
                    }
                } else if tag == ga_tag::WITNESS {
                    let end = self.sm2_id_used + bytes.len();
                    if end > limits::SM2_ID_MAX {
                        return Err(Sw::WRONG_DATA);
                    }
                    self.sm2_id[self.sm2_id_used..end].copy_from_slice(bytes);
                    self.sm2_id_used = end;
                } else {
                    p.crypto
                        .stream(
                            match tag {
                                ga_tag::KEM_CIPHERTEXT => StreamOperation::DecapsulateUpdate,
                                ga_tag::MLDSA_MU => StreamOperation::MldsaMuUpdate,
                                _ => StreamOperation::SignUpdate,
                            },
                            a,
                            s,
                            bytes,
                            &mut [],
                        )
                        .map_err(|_| Sw::UNABLE_TO_PROCESS)?;
                }
                Ok(())
            })
        } else {
            self.consume_classic(b, &mut w.classic_with(p.memory), p)
        }
    }
    pub fn finish(
        &mut self,
        h: Header,
        le: u32,
        w: &mut SessionWorkspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(u32, Sw), Sw> {
        // ATTEST F9 uses P1 as the subject key slot, unlike GA which uses P2.
        // P2 is reserved (00); the signer is always the attestation identity.
        if h.ins == INS_ATTEST {
            self.request = Request::None;
            if h.p2 != 0x00 {
                return Err(Sw::WRONG_P1P2);
            }
            if self.used != 0 {
                return Err(Sw::WRONG_LENGTH);
            }
            let id = repo::slot(h.p1)?;
            let a = w.attestation_with(p.memory);
            if let Err(e) = a.prepare(id, p) {
                a.close(p);
                return Err(e);
            }
            return Ok((a.total as u32, Sw::SUCCESS));
        }
        if let Request::Stream(a) = self.request {
            self.ga.finish()?;
            if self.stream_phase != StreamPhase::Payload {
                return Err(Sw::WRONG_DATA);
            }
            self.check_private(self.stream_pin_policy)?;
            self.touch(self.stream_touch_policy, p)?;
            self.authorize_private(self.stream_pin_policy)?;
            let SessionWorkspace::Stream(s) = w else {
                return Err(Sw::UNABLE_TO_PROCESS);
            };
            if crate::platform_api::mlkem::parameters(a).is_some() {
                use crate::platform_api::mlkem::SHARED_KEY_BYTES;
                let mut secret = [0; SHARED_KEY_BYTES];
                let result =
                    p.crypto
                        .stream(StreamOperation::DecapsulateFinal, a, s, &[], &mut secret);
                abort_stream(a, s, p);
                self.request = Request::None;
                // A provider can write a partial secret before returning an error.
                let response = if matches!(result, Ok(SHARED_KEY_BYTES)) {
                    w.classic_with(p.memory).output[..SHARED_KEY_BYTES].copy_from_slice(&secret);
                    self.wrapped(SHARED_KEY_BYTES)
                } else {
                    Err(Sw::UNABLE_TO_PROCESS)
                };
                p.memory.wipe(&mut secret);
                return response.map(|n| (n, Sw::SUCCESS));
            }
            let n = p
                .crypto
                .stream(StreamOperation::SignFinal, a, s, &[], &mut [])
                .map_err(|_| Sw::UNABLE_TO_PROCESS)?;
            self.request = Request::None;
            let total = self.wrapped(n)?;
            self.response = ResponseBacking::Crypto(a);
            return Ok((total, Sw::SUCCESS));
        }
        let result = self.finish_classic(h, le, &mut w.classic_with(p.memory), p);
        if result.is_ok()
            && let Some(PendingPublicKey {
                slot_index: id,
                include_metadata: metadata,
                generated_algorithm,
            }) = self.pending_public.take()
        {
            let result = self.finish_public(id, metadata, generated_algorithm, w, p);
            if result.is_err() {
                self.close(w, p);
            }
            return result;
        }
        result
    }
    // Encoding a prepared public stream is disjoint from private operations.
    #[inline(never)]
    fn finish_public(
        &mut self,
        id: usize,
        metadata: bool,
        generated_algorithm: Option<u8>,
        w: &mut SessionWorkspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(u32, Sw), Sw> {
        let mut m = [0; repo::META];
        let (a, n) = if let Some(a) = generated_algorithm {
            // The seed crosses the workspace variant transition only on this
            // bounded stack frame. Persistent staging owns the eventual commit.
            let mut seed = [0; crate::platform_api::mlkem::SEED_BYTES];
            let length = repo::material(a);
            seed[..length].copy_from_slice(&w.classic_with(p.memory).key.bytes[..length]);
            let s = w.stream_with(p.memory);
            let result = p
                .crypto
                .stream(StreamOperation::PublicInit, a, s, &seed[..length], &mut [])
                .map_err(|_| Sw::UNABLE_TO_PROCESS);
            p.memory.wipe(&mut seed);
            (a, result?)
        } else {
            repo::read_meta(id, p, &mut m)?;
            let a = m[repo::ALGORITHM];
            let s = w.stream_with(p.memory);
            (a, super::init_public_stream(id, a, s, p)?)
        };
        self.memory(n);
        self.response = ResponseBacking::Crypto(a);
        let mut at = if metadata {
            self.metadata_header(a, &m)
        } else {
            0
        };
        let tag = if crate::platform_api::mlkem::parameters(a).is_some() {
            key_tag::PUBLIC_MLKEM
        } else {
            key_tag::PUBLIC_MLDSA
        };
        at += crate::mechanisms::public_key::envelope(
            &mut self.header[at..],
            super::keys::public_template(metadata),
            tag,
            n,
        )?;
        self.header_len = at;
        Ok(((at + n) as u32, Sw::SUCCESS))
    }
    pub fn read(
        &mut self,
        offset: usize,
        out: &mut [u8],
        w: &mut SessionWorkspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<usize, Sw> {
        if let SessionWorkspace::Attestation(a) = w {
            return a.read(offset, out, p);
        }
        if let ResponseBacking::Crypto(a) = self.response {
            let SessionWorkspace::Stream(s) = w else {
                return Err(Sw::UNABLE_TO_PROCESS);
            };
            if !canokey_protocol::response::checked_window(
                offset,
                out.len(),
                self.header_len + self.body_len,
            ) {
                return Err(Sw::UNABLE_TO_PROCESS);
            }
            let head = self.header_len.saturating_sub(offset).min(out.len());
            out[..head].copy_from_slice(
                &self.header[offset.min(self.header_len)..offset.min(self.header_len) + head],
            );
            if head < out.len() {
                let n = p
                    .crypto
                    .stream(StreamOperation::Read, a, s, &[], &mut out[head..])
                    .map_err(|_| Sw::UNABLE_TO_PROCESS)?;
                if n != out.len() - head {
                    return Err(Sw::UNABLE_TO_PROCESS);
                }
            }
            if offset + out.len() == self.header_len + self.body_len
                && let Some(id) = self.pending_commit.take()
            {
                if let Err(error) = p.storage.stage_commit(repo::KEYS[id as usize]) {
                    p.storage.stage_abort();
                    return Err(repo::space(error));
                }
            }
            Ok(out.len())
        } else {
            self.read_classic(offset, out, &mut w.classic_with(p.memory), p)
        }
    }
    /// Release native/staged resources before the registry erases the active
    /// workspace and drops this applet. No classic workspace is constructed.
    pub(crate) fn deselect(
        &mut self,
        w: &mut SessionWorkspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) {
        if matches!(self.request, Request::Put) {
            p.storage.stage_abort();
        }
        self.auth_clear(p);
        self.close_external(w, p);
    }
    pub fn close(
        &mut self,
        w: &mut SessionWorkspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) {
        if !self.close_external(w, p) {
            self.close_classic(&mut w.classic_with(p.memory), p);
        }
    }
    fn close_external(
        &mut self,
        w: &mut SessionWorkspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> bool {
        self.abort_generation(p);
        if let SessionWorkspace::Attestation(a) = w {
            a.close(p);
            self.memory(0);
            return true;
        }
        if let SessionWorkspace::Stream(s) = w {
            let a = match self.response {
                ResponseBacking::Crypto(a) => a,
                _ => match self.request {
                    Request::Stream(a) => a,
                    // No primitive is live when close has no stream request;
                    // P256 is the harmless ABI value accepted by Abort.
                    _ => alg::P256,
                },
            };
            abort_stream(a, s, p);
            self.memory(0);
            true
        } else {
            false
        }
    }
}
