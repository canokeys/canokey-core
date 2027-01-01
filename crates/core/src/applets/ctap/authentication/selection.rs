// SPDX-License-Identifier: Apache-2.0
//! Ordinary credential selection and product create/assert transaction adapter.
use super::*;
use canokey_ctap::selection::{self, Walk};
pub(super) struct Operation<'a, 'p, B: crate::platform_api::Backends> {
    pub session: &'a mut Session,
    pub params: &'a Parameters,
    pub workspace: &'a mut SessionWorkspace,
    pub platform: &'a mut Platform<'p, B>,
    pub rp: &'a [u8; 32],
    pub uv: bool,
    pub min_pin_length: Option<u8>,
    pub selected: Option<credential::Id>,
    pub user_slot: Option<u8>,
    pub count: u8,
}
impl<B: crate::platform_api::Backends> selection::Backend for Operation<'_, '_, B> {
    type Error = Status;
    type Output = usize;
    #[inline(always)]
    fn select(&mut self) -> Result<bool, Status> {
        let params = self.params;
        let rp = self.rp;
        let p = &mut *self.platform;
        let w = &mut self.workspace.classic_with(p.memory);
        let session = &mut *self.session;
        let mut scratch = canokey_ctap::workspace::Reservation::new(w.input, p.memory);
        let selected = selection::listed(
            params.ids().iter().map(|id| Ok::<_, Status>(Some(id))),
            Walk::First,
            |id| {
                let user_slot = if id[1] & resident::RESIDENT != 0 {
                    let Some((index, _)) = resident::find(id, rp, scratch.bytes(), p)? else {
                        return Ok(None);
                    };
                    Some(index)
                } else {
                    None
                };
                match credential::select(id, session.sm2, rp, w.key, p) {
                    Ok(_) if id[1] & credential::CRED_PROTECT_MASK != 3 || self.uv => {
                        Ok(Some((*id, user_slot)))
                    }
                    Ok(_) | Err(Status::NoCredentials) => Ok(None),
                    Err(error) => Err(error),
                }
            },
        )?;
        if let Some((id, user_slot)) = selected {
            self.selected = Some(id);
            self.user_slot = user_slot;
        }
        if !params.make && !params.list_present {
            let mut next = crate::platform_api::Record::CTAP_CREDENTIALS;
            let mut scan = resident::Scan::new();
            while let Some((index, id)) =
                scan.discover(&mut next, rp, self.uv, scratch.bytes(), p)?
            {
                self.count += 1;
                if self.selected.is_none() {
                    self.selected = Some(id);
                    self.user_slot = Some(index);
                }
            }
        }
        p.memory.wipe(&mut w.key.bytes);
        Ok(self.selected.is_some())
    }
    #[inline(always)]
    fn presence(&mut self, up: bool) -> Result<(), Status> {
        if !up {
            return Ok(());
        }
        self.session.credential_presence(self.platform)
    }
    #[inline(always)]
    fn excluded(result: Result<(), Status>) -> Status {
        match result {
            Err(status @ (Status::Cancelled | Status::UpRequired)) => status,
            _ => Status::CredentialExcluded,
        }
    }
    #[inline(always)]
    fn no_credentials() -> Status {
        Status::NoCredentials
    }
    #[inline(always)]
    fn consume_presence(&mut self) {
        // Successful normal UP consumes standard grants except LBW. Silent
        // assertions keep the authorization used for interactive assertions.
        self.session
            .pin
            .retain_token_permissions(pin::PERMISSION_LARGE_BLOB_WRITE);
        if self.session.pin.token().permissions() == 0 {
            self.session
                .pin
                .consume_token(|bytes| self.platform.memory.wipe(bytes));
        }
    }
    #[inline(always)]
    fn complete(self) -> Result<usize, Status> {
        let params = self.params;
        let rp = self.rp;
        let p = &mut *self.platform;
        let w = &mut self.workspace.classic_with(p.memory);
        let session = &mut *self.session;
        let uv = self.uv;
        if let Some(hmac) = &params.hmac {
            // CTAP 2.3 §6.2.2 processes §12.7 after PIN/UV and credential lookup.
            if !params.up {
                return Err(Status::UnsupportedOption);
            }
            session.prepare_hmac(hmac, w, p)?;
        }
        if !params.make {
            session.assertion.rp = *rp;
            session.assertion.client_hash = params.client_hash;
            session.assertion.next = self.user_slot.unwrap_or(0);
            session.assertion.remaining = self.count.saturating_sub(1);
            session.assertion.uv = uv;
            session.assertion.up = params.up;
            session.assertion.get_cred_blob = params.get_cred_blob;
            session.assertion.get_large_blob_key = params.large_blob_key;
            session.assertion.third_party_payment = params.third_party_payment;
            return session.sign_assertion(
                &self.selected.ok_or(Status::NoCredentials)?,
                self.user_slot,
                self.count,
                self.count > 1,
                w,
                p,
            );
        }
        let scheme = params.scheme.ok_or(Status::UnsupportedAlgorithm)?;
        let mut blob_key = [0x00; resident::LARGE_BLOB_KEY_BYTES];
        let mut reservation = canokey_ctap::workspace::Reservation::new(&mut blob_key, p.memory);
        let mut registration = Registration {
            session,
            params,
            workspace: self.workspace,
            platform: p,
            rp,
            uv,
            min_pin_length: self.min_pin_length,
            scheme,
            blob_key: params
                .large_blob_key
                .then(|| reservation.bytes().try_into().unwrap()),
        };
        let (length, pending) =
            canokey_ctap::registration::prepare(params.resident, &mut registration)?;
        let pending = pending.map_credential(|_| ());
        // The staged record identifies its target. Both response kinds publish
        // in Applet::complete, in this same serialized turn after Command returns.
        registration.session.pending_registration =
            super::super::registration::Pending::new(pending);
        Ok(length)
    }
}

struct Registration<'a, 'p, B: crate::platform_api::Backends> {
    session: &'a mut Session,
    params: &'a Parameters,
    workspace: &'a mut SessionWorkspace,
    platform: &'a mut Platform<'p, B>,
    rp: &'a [u8; 32],
    uv: bool,
    min_pin_length: Option<u8>,
    scheme: credential::Scheme,
    blob_key: Option<&'a mut [u8; resident::LARGE_BLOB_KEY_BYTES]>,
}
impl<B: crate::platform_api::Backends> canokey_ctap::registration::Backend
    for Registration<'_, '_, B>
{
    type Error = Status;
    type Credential = credential::Id;
    type Publication = super::super::registration::Publication;
    type Output = usize;
    #[inline(always)]
    fn create(&mut self) -> Result<Self::Credential, Status> {
        let params = self.params;
        let rp = self.rp;
        let p = &mut *self.platform;
        let w = &mut self.workspace.classic_with(p.memory);
        let session = &mut *self.session;
        let id = credential::create(
            self.scheme,
            params.protection
                | if params.third_party_payment {
                    credential::THIRD_PARTY_PAYMENT
                } else {
                    0
                }
                | if params.large_blob_key {
                    resident::LARGE_BLOB_KEY
                } else {
                    0
                }
                | if params.resident {
                    resident::RESIDENT
                } else {
                    0
                },
            session.sm2,
            rp,
            w.key,
            p,
        )?;
        Ok(id)
    }
    #[inline(always)]
    fn stage(&mut self, id: &Self::Credential) -> Result<Self::Publication, Status> {
        let params = self.params;
        let rp = self.rp;
        let p = &mut *self.platform;
        let w = &mut self.workspace.classic_with(p.memory);
        // Stage the complete group while the ECC/PQ credential key is live.
        // Release this scratch before signing; only commit publishes the stage.
        // Unrelated record replacements use the separate platform temp file.
        const COPY_OFFSET: usize = crate::platform_api::key_layout::ECC_PUBLIC
            + crate::platform_api::key_layout::ECC_PUBLIC_BYTES;
        const {
            assert!(crate::platform_api::key_layout::SIZE - COPY_OFFSET >= resident::COPY_BYTES);
        }
        if let Some(key) = self.blob_key.as_deref_mut() {
            p.crypto.random(key).map_err(|_| Status::Other)?;
        }
        let record = resident::prepare(
            params,
            id,
            rp,
            self.blob_key.as_deref(),
            w.output,
            (&mut w.key.bytes[COPY_OFFSET..COPY_OFFSET + resident::COPY_BYTES])
                .try_into()
                .unwrap(),
            p,
        )?;
        super::super::registration::publication(record).inspect_err(|_| {
            use canokey_platform_api::Storage as _;
            p.storage.stage_abort();
        })
    }
    #[inline(always)]
    fn commit(&mut self, _: &Self::Credential, record: &Self::Publication) -> Result<(), Status> {
        canokey_ctap::registration::Publisher::commit(
            &mut super::super::registration::Publisher(self.platform.storage),
            &(),
            record,
        )
    }
    #[inline(always)]
    fn abort(&mut self, _: &Self::Publication) {
        use canokey_platform_api::Storage as _;
        self.platform.storage.stage_abort();
    }
    #[inline(always)]
    fn respond(&mut self, id: &Self::Credential) -> Result<usize, Status> {
        let params = self.params;
        let rp = self.rp;
        let p = &mut *self.platform;
        let w = &mut self.workspace.classic_with(p.memory);
        let session = &mut *self.session;
        let algorithm = credential::native_algorithm(self.scheme);
        let uv = self.uv;
        let min_pin_length = self.min_pin_length;
        respond(
            &Signing {
                id,
                rp,
                client_hash: &params.client_hash,
                algorithm,
                sm2: session.sm2,
                make: true,
                make_blob_key: self.blob_key.as_deref(),
                get_large_blob_key: false,
                up: params.up,
                uv,
                user_slot: None,
                count: 0,
                details: false,
                min_pin_length,
                hmac_secret: params.hmac_secret,
                hmac: &session.assertion.hmac,
                cred_blob: params.cred_blob_len.map(|n| params.resident && n <= 32),
                get_cred_blob: params.get_cred_blob,
                third_party_payment: params.third_party_payment,
                protection: params.protection_requested.then_some(params.protection),
            },
            w,
            p,
            &mut session.auth_response,
        )
    }
}
