// SPDX-License-Identifier: Apache-2.0
//! Key generation, public-key encoding and private operations.
use super::*;
use crate::platform_api::EC_POINT_UNCOMPRESSED;
use crate::platform_api::alg;
use crate::platform_api::sm2_packet;
use crate::runtime::workspace::agreement_layout as agreement;

// GM/T 0003.4 default SM2 user identity, used for both parties unless supplied.
const SM2_DEFAULT_ID: &[u8; 16] = b"1234567812345678";
// SEC1 uncompressed point: 04 followed by the two SM2 coordinates.
const SM2_POINT_BYTES: usize = 1 + agreement::PUBLIC_BYTES;
// Response tag and one-byte point length precede that point in the GA reply.
const SM2_POINT_END: usize = 2 + SM2_POINT_BYTES;

// The caller supplies a zeroed packet so unused identity bytes and the scalar
// start empty. Filling it in place avoids returning a second packet aggregate.
fn parse_sm2_packet(
    exp: &mut &[u8],
    own: Option<&[u8]>,
    packet: &mut [u8; sm2_packet::SIZE],
) -> Result<usize, Sw> {
    for (tag, at) in [
        (ga_tag::PEER_STATIC, sm2_packet::PEER_STATIC),
        (ga_tag::PEER_EPHEMERAL, sm2_packet::PEER_EPHEMERAL),
    ] {
        let (t, v) = codec::take(exp)?;
        if t != tag || v.len() != SM2_POINT_BYTES || v[0] != EC_POINT_UNCOMPRESSED {
            return Err(Sw::WRONG_DATA);
        }
        packet[at..at + 64].copy_from_slice(&v[1..]);
    }
    packet[sm2_packet::PEER_ID] = SM2_DEFAULT_ID.len() as u8;
    packet[sm2_packet::PEER_ID + 1..sm2_packet::PEER_ID + 1 + SM2_DEFAULT_ID.len()]
        .copy_from_slice(SM2_DEFAULT_ID);
    if exp.first() == Some(&ga_tag::PEER_ID) {
        let (_, v) = codec::take(exp)?;
        if v.is_empty() || v.len() > limits::SM2_ID_MAX {
            return Err(Sw::WRONG_DATA);
        }
        packet[sm2_packet::PEER_ID] = v.len() as u8;
        packet[sm2_packet::PEER_ID + 1..sm2_packet::PEER_ID + 1 + v.len()].copy_from_slice(v);
    }
    packet[sm2_packet::OWN_ID] = SM2_DEFAULT_ID.len() as u8;
    packet[sm2_packet::OWN_ID + 1..sm2_packet::OWN_ID + 1 + SM2_DEFAULT_ID.len()]
        .copy_from_slice(SM2_DEFAULT_ID);
    if let Some(v) = own {
        if v.len() > limits::SM2_ID_MAX {
            return Err(Sw::WRONG_DATA);
        }
        packet[sm2_packet::OWN_ID] = v.len() as u8;
        packet[sm2_packet::OWN_ID + 1..sm2_packet::OWN_ID + 1 + v.len()].copy_from_slice(v);
    }
    let mut klen = limits::SM2_KDF_DEFAULT_BYTES;
    if !exp.is_empty() {
        let (t, v) = codec::take(exp)?;
        if t != ga_tag::OUTPUT_LENGTH || v.len() != 2 {
            return Err(Sw::WRONG_DATA);
        }
        klen = u16::from_be_bytes(v.try_into().unwrap()) as usize;
    }
    if !exp.is_empty() || klen == 0 || klen > limits::SM2_KDF_MAX_BYTES {
        return Err(Sw::WRONG_DATA);
    }
    Ok(klen)
}

pub(super) fn public_envelope(
    header: &mut [u8],
    metadata: bool,
    n: usize,
    rsa: bool,
    point: usize,
    public_bytes: usize,
) -> Result<usize, Sw> {
    let mut at = 0;
    // RSA includes modulus/exponent headers and the four-byte exponent.
    // Streaming public bytes already include any point prefix.
    let inner = if rsa {
        n + 4 + 2 + crate::platform_api::key_layout::EXPONENT_BYTES
    } else {
        n + point + if n + point < 128 { 2 } else { 3 }
    };
    at += codec::header(
        &mut header[at..],
        if metadata {
            &[metadata_tag::PUBLIC_KEY]
        } else {
            &key_tag::PUBLIC_TEMPLATE
        },
        inner,
    )?;
    at += codec::header(
        &mut header[at..],
        &[if rsa {
            key_tag::MODULUS
        } else {
            key_tag::PUBLIC_POINT
        }],
        public_bytes,
    )?;
    Ok(at)
}
impl Piv {
    #[inline(never)]
    pub(super) fn public(
        &mut self,
        id: usize,
        m: &[u8; repo::META],
        metadata: bool,
        w: &mut Workspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<u32, Sw> {
        if m[repo::ORIGIN] == 0 {
            return Err(Sw::REFERENCE_NOT_FOUND);
        }
        let a = m[repo::ALGORITHM];
        if let Some(n) = repo::public_bytes(a) {
            self.pending_public = Some(PendingPublicKey {
                slot_index: id,
                include_metadata: metadata,
                generated_algorithm: None,
            });
            return Ok(n as u32);
        }
        repo::load(id, m, &mut w.key.bytes, p)?;
        let n = p
            .crypto
            .key_operation(KeyOperation::Public, a, &mut w.key, &[], w.output)
            .map_err(|_| Sw::UNABLE_TO_PROCESS)?;
        self.classic_public_response(m, metadata, n, w)
    }
    #[inline(never)]
    fn classic_public_response(
        &mut self,
        m: &[u8; repo::META],
        metadata: bool,
        n: usize,
        w: &Workspace,
    ) -> Result<u32, Sw> {
        let a = m[repo::ALGORITHM];
        self.memory(n);
        let rsa = repo::rsa(a);
        let point = usize::from(!rsa && !repo::edwards(a) && !repo::montgomery(a));
        let mut at = if metadata {
            self.metadata_header(a, m)
        } else {
            0
        };
        at += public_envelope(&mut self.header[at..], metadata, n, rsa, point, n + point)?;
        if rsa {
            self.suffix[..2].copy_from_slice(&[key_tag::EXPONENT, 0x04]);
            self.suffix[2..]
                .copy_from_slice(&w.key.bytes[..crate::platform_api::key_layout::EXPONENT_BYTES]);
            self.suffix_len = 6;
        } else if point != 0 {
            self.header[at] = EC_POINT_UNCOMPRESSED;
            at += 1;
        }
        self.header_len = at;
        Ok((at + n + self.suffix_len) as u32)
    }
    #[inline(never)]
    pub(super) fn generate(
        &mut self,
        h: Header,
        w: &mut Workspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<u32, Sw> {
        self.authorized()?;
        // Minimum AC template: two-byte outer header plus algorithm TLV(3).
        if self.used < 5 {
            return Err(Sw::WRONG_LENGTH);
        }
        // GENERATE KEY: P1 is reserved (00), P2 selects the destination slot.
        // Algorithm and policies are carried in the AC data template.
        if h.p1 != 0x00 {
            return Err(Sw::WRONG_P1P2);
        }
        let id = repo::slot(h.p2)?;
        let mut b = codec::object(&w.input[..self.used], key_tag::GENERATION_TEMPLATE)?;
        let (t, v) = codec::take(&mut b)?;
        if t != key_tag::ALGORITHM || v.len() != 1 {
            return Err(Sw::WRONG_DATA);
        }
        let a = repo::algorithm(v[0], &self.config)?;
        if id == repo::ATTESTATION_KEY && a != alg::P256 {
            return Err(Sw::WRONG_DATA);
        }
        let mut m = [0; repo::META];
        repo::read_meta(id, p, &mut m)?;
        m[repo::ALGORITHM] = a;
        m[repo::ORIGIN] = 1;
        repo::set_name(&mut m, &[]);
        repo::policies(&mut m, b)?;
        if repo::pq(a) {
            p.crypto
                .random(&mut w.key.bytes[..repo::material(a)])
                .map_err(|_| Sw::UNABLE_TO_PROCESS)?;
            // Keep the previous slot untouched until the final public chunk.
            // Only the compact metadata/seed record is staged, never the public key.
            self.pending_commit = Some(id as u8);
            crate::mechanisms::key_storage::stage(
                p.storage,
                repo::KEYS[id],
                repo::rsa(a),
                repo::width(a),
                &w.key.bytes,
                repo::footer(&m),
            )
            .map_err(repo::space)?;
            self.pending_public = Some(PendingPublicKey {
                slot_index: id,
                include_metadata: false,
                generated_algorithm: Some(a),
            });
            Ok(0) // finish_public supplies the encoded streaming response length.
        } else {
            let n = p
                .crypto
                .key_operation(KeyOperation::GeneratePublic, a, &mut w.key, &[], w.output)
                .map_err(|_| Sw::UNABLE_TO_PROCESS)?;
            repo::save(id, &m, &w.key.bytes, p)?;
            self.classic_public_response(&m, false, n, w)
        }
    }
    #[inline(never)]
    pub(super) fn general_authenticate(
        &mut self,
        h: Header,
        w: &mut Workspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<u32, Sw> {
        let mut fields: [Option<&[u8]>; ga_field::COUNT] = [None; ga_field::COUNT];
        for (i, field) in fields.iter_mut().enumerate() {
            *field = self.ga.field(i, w.input);
        }
        if h.p2 == reference::MANAGEMENT {
            return self.management_auth(h, &fields, w.output.as_mut_slice(), p);
        }
        let id = repo::slot(h.p2)?;
        let mut m = [0; repo::META];
        repo::read_meta(id, p, &mut m)?;
        if m[repo::ORIGIN] == 0 {
            return Err(Sw::CONDITIONS_NOT_SATISFIED);
        }
        let a = repo::algorithm(h.p1, &self.config).map_err(|_| Sw::WRONG_P1P2)?;
        if a != m[repo::ALGORITHM] {
            return Err(Sw::WRONG_P1P2);
        }
        let sm2_agreement = a == alg::SM2 && fields[ga_field::CHALLENGE].is_none();
        // Tag 80 is the own identity in SM2 agreement, not a management witness.
        if (!sm2_agreement && fields[ga_field::WITNESS].is_some())
            || fields[ga_field::RESPONSE] != Some(&[][..])
        {
            return Err(Sw::WRONG_DATA);
        }
        self.auth_clear(p);
        // GA operation selection is in the nested tags: 81 carries signing/
        // RSA input, 85 carries agreement input, and empty 82 requests output.
        // SM2 without 81 enters its dedicated multi-step agreement protocol.
        if sm2_agreement {
            return self.sm2_agree(id, &m, w, p);
        }
        // A signing GA must not leave a previous SM2 initiator exchange live.
        self.agreement = None;
        p.memory.wipe(w.agreement);
        let (op, data) = if let Some(input) = fields[ga_field::CHALLENGE] {
            if fields[ga_field::EXPONENTIATION].is_some() || input.is_empty() {
                return Err(Sw::WRONG_DATA);
            }
            if repo::rsa(a) {
                if input.len() != repo::width(a) * 2 {
                    return Err(Sw::WRONG_LENGTH);
                }
                (KeyOperation::RsaRaw, input)
            } else if repo::montgomery(a) {
                return Err(Sw::WRONG_DATA);
            } else {
                if !repo::edwards(a)
                    && (input.len() > repo::width(a) || (a == alg::SM2 && input.len() != 32))
                {
                    return Err(Sw::WRONG_LENGTH);
                }
                (KeyOperation::EcSign, input)
            }
        } else if let Some(peer) = fields[ga_field::EXPONENTIATION] {
            // F9 is signing-only; Ed25519/RSA do not implement this ECDH
            // form. SM2 must use its identity-bound key-exchange protocol,
            // never plain ECDH with the same static key.
            if id == repo::ATTESTATION_KEY || repo::edwards(a) || a == alg::SM2 || repo::rsa(a) {
                return Err(Sw::WRONG_DATA);
            }
            if repo::montgomery(a) {
                if peer.len() != repo::width(a) {
                    return Err(Sw::WRONG_DATA);
                }
                (KeyOperation::Agree, peer)
            } else {
                if peer.len() != repo::width(a) * 2 + 1 || peer[0] != EC_POINT_UNCOMPRESSED {
                    return Err(Sw::WRONG_DATA);
                }
                (KeyOperation::Agree, &peer[1..])
            }
        } else {
            return Err(Sw::WRONG_DATA);
        };
        // Validate both operation shape and PIN authorization before a gesture.
        self.check_private(m[repo::PIN_POLICY])?;
        self.touch(m[repo::TOUCH_POLICY], p)?;
        self.authorize_private(m[repo::PIN_POLICY])?;
        repo::load(id, &m, &mut w.key.bytes, p)?;
        // C PIV left-pads digest integers to the curve width. The native
        // primitive requires that exact width (including P-521's leading byte).
        const P521_BYTES: usize = 66;
        let mut padded = [0; P521_BYTES];
        let data = if matches!(op, KeyOperation::EcSign) && !repo::edwards(a) {
            let width = repo::width(a);
            padded[width - data.len()..width].copy_from_slice(data);
            &padded[..width]
        } else {
            data
        };
        let mut n = p
            .crypto
            .key_operation(op, a, &mut w.key, data, w.output)
            .map_err(|_| Sw::UNABLE_TO_PROCESS)?;
        if matches!(op, KeyOperation::EcSign) && !repo::edwards(a) && a != alg::SM2 {
            n = der_signature(w.output, n)?;
        }
        self.wrapped(n)
    }
    fn sm2_step2(
        &mut self,
        packet: &mut [u8; sm2_packet::SIZE],
        w: &mut Workspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(), Sw> {
        sm2_key(KeyOperation::Public, w, p)?;
        if !codec::equal(
            &w.output[..64],
            &w.agreement[agreement::STATIC_PUBLIC..agreement::ID_LENGTH],
        ) {
            return Err(Sw::CONDITIONS_NOT_SATISFIED);
        }
        packet[..32].copy_from_slice(&w.agreement[agreement::SCALAR..agreement::EPHEMERAL_PUBLIC]);
        let n = w.agreement[agreement::ID_LENGTH] as usize;
        if n > 0 {
            packet[sm2_packet::OWN_ID] = n as u8;
            packet[sm2_packet::OWN_ID + 1..sm2_packet::OWN_ID + 1 + n]
                .copy_from_slice(&w.agreement[agreement::ID..agreement::ID + n]);
        }
        w.key.bytes[..32].copy_from_slice(&packet[..32]);
        sm2_key(KeyOperation::Public, w, p)?;
        if !codec::equal(
            &w.output[..64],
            &w.agreement[agreement::EPHEMERAL_PUBLIC..agreement::STATIC_PUBLIC],
        ) {
            return Err(Sw::CONDITIONS_NOT_SATISFIED);
        }
        self.clear_agreement(w, p);
        Ok(())
    }

    fn sm2_responder(
        packet: &mut [u8; sm2_packet::SIZE],
        w: &mut Workspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(), Sw> {
        sm2_key(KeyOperation::Generate, w, p)?;
        packet[..32].copy_from_slice(&w.key.bytes[..32]);
        sm2_key(KeyOperation::Public, w, p)?;
        // The peer template and IDs now belong to packet; GA no longer reads
        // w.input. Preserve any other slot's initiator state in w.agreement.
        // finish_classic wipes this public-point scratch on either outcome.
        w.input[0] = EC_POINT_UNCOMPRESSED;
        w.input[1..SM2_POINT_BYTES].copy_from_slice(&w.output[..agreement::PUBLIC_BYTES]);
        Ok(())
    }

    #[inline(never)]
    pub(super) fn sm2_agree(
        &mut self,
        id: usize,
        m: &[u8; repo::META],
        w: &mut Workspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<u32, Sw> {
        let result = (|| {
            let field = |i: usize| self.ga.field(i, w.input);
            if field(ga_field::RESPONSE) != Some(&[][..]) {
                return Err(Sw::WRONG_DATA);
            }
            let own = field(ga_field::WITNESS);
            if own.is_some_and(|v| v.is_empty() || v.len() > limits::SM2_ID_MAX) {
                return Err(Sw::WRONG_DATA);
            }
            let exp = field(ga_field::EXPONENTIATION);
            self.check_private(m[repo::PIN_POLICY])?;
            repo::load(id, m, &mut w.key.bytes, p)?;
            // No peer template (85): initiator step 1 generates an ephemeral
            // key and retains it for a later request on this same key slot.
            if exp.is_none() {
                let mut identity = [0; limits::SM2_ID_MAX];
                let identity_len = own.map_or(0, |v| {
                    identity[..v.len()].copy_from_slice(v);
                    v.len()
                });
                self.touch(m[repo::TOUCH_POLICY], p)?;
                // Consume the one-use PIN grant only after the gesture
                // succeeds, matching the classic sign/decipher path.
                self.authorize_private(m[repo::PIN_POLICY])?;
                return self.sm2_start(id, Some(&identity[..identity_len]), w, p);
            }
            let mut exp = exp.unwrap();
            // A bare 04||X||Y would be plain ECDH. SM2 expects a nested
            // template with both static and ephemeral peer points instead.
            if exp.first() == Some(&EC_POINT_UNCOMPRESSED) {
                return Err(Sw::WRONG_DATA);
            }
            let mut packet = [0; sm2_packet::SIZE];
            let klen = parse_sm2_packet(&mut exp, own, &mut packet)?;
            // Same-slot retained state means initiator step 2; otherwise this
            // is the responder path. Step 2 must reuse its original own ID,
            // so a new witness/identity field is forbidden.
            let step2 = self.agreement == Some(id);
            if step2 && own.is_some() {
                return Err(Sw::WRONG_DATA);
            }
            self.touch(m[repo::TOUCH_POLICY], p)?;
            self.authorize_private(m[repo::PIN_POLICY])?;
            if step2 {
                self.sm2_step2(&mut packet, w, p)?;
            } else {
                Self::sm2_responder(&mut packet, w, p)?;
            }
            repo::load(id, m, &mut w.key.bytes, p)?;
            packet[sm2_packet::ROLE] = u8::from(!step2);
            packet[sm2_packet::OUTPUT_LENGTH] = klen as u8;
            let result = p
                .crypto
                .key_operation(
                    KeyOperation::Sm2Exchange,
                    alg::SM2,
                    &mut w.key,
                    &packet,
                    w.output,
                )
                .map_err(|_| Sw::WRONG_DATA);
            p.memory.wipe(&mut packet);
            let n = result?;
            if n != klen {
                return Err(Sw::UNABLE_TO_PROCESS);
            }
            if step2 {
                return self.wrapped(n);
            }
            let mut h = [0; 4];
            let hl = codec::header(&mut h, &[ga_tag::EXPONENTIATION], n)?;
            w.output.copy_within(0..n, SM2_POINT_END + hl);
            // 82 carries the ephemeral point, 85 the derived key; 7C wraps both.
            w.output[..2].copy_from_slice(&[ga_tag::RESPONSE, SM2_POINT_BYTES as u8]);
            w.output[2..SM2_POINT_END].copy_from_slice(&w.input[..SM2_POINT_BYTES]);
            w.output[SM2_POINT_END..SM2_POINT_END + hl].copy_from_slice(&h[..hl]);
            self.memory(SM2_POINT_END + hl + n);
            self.header_len = codec::header(&mut self.header, &[ga_tag::TEMPLATE], self.body_len)?;
            Ok((self.header_len + self.body_len) as u32)
        })();
        if result.is_err() {
            self.clear_agreement(w, p);
        }
        result
    }

    fn sm2_start(
        &mut self,
        id: usize,
        own: Option<&[u8]>,
        w: &mut Workspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<u32, Sw> {
        if self.agreement.is_some() {
            return Err(Sw::CONDITIONS_NOT_SATISFIED);
        }
        sm2_key(KeyOperation::Public, w, p)?;
        w.agreement[agreement::STATIC_PUBLIC..agreement::ID_LENGTH]
            .copy_from_slice(&w.output[..64]);
        sm2_key(KeyOperation::Generate, w, p)?;
        w.agreement[agreement::SCALAR..agreement::EPHEMERAL_PUBLIC]
            .copy_from_slice(&w.key.bytes[..32]);
        sm2_key(KeyOperation::Public, w, p)?;
        w.agreement[agreement::EPHEMERAL_PUBLIC..agreement::STATIC_PUBLIC]
            .copy_from_slice(&w.output[..64]);
        w.agreement[agreement::ID_LENGTH] = own.map_or(0, |v| v.len() as u8);
        if let Some(v) = own {
            w.agreement[agreement::ID..agreement::ID + v.len()].copy_from_slice(v);
        }
        w.output.copy_within(0..64, 1);
        w.output[0] = EC_POINT_UNCOMPRESSED;
        self.agreement = Some(id);
        self.wrapped(SM2_POINT_BYTES)
    }
}

/// SM2 public/generate primitive on the loaded workspace key; the output
/// stays in `w.output` and any failure maps to the shared 6F00 status.
// Keep the native adapter out of line across the seven agreement call sites.
#[inline(never)]
fn sm2_key(
    op: KeyOperation,
    w: &mut Workspace,
    p: &mut Platform<'_, impl crate::platform_api::Backends>,
) -> Result<(), Sw> {
    p.crypto
        .key_operation(op, alg::SM2, &mut w.key, &[], w.output)
        .map(|_| ())
        .map_err(|_| Sw::UNABLE_TO_PROCESS)
}
