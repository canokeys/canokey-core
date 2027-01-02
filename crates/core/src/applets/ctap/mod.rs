// SPDX-License-Identifier: Apache-2.0
//! Shared CTAP parsing, PIN session and prepared responses for HID and APDU.

use canokey_platform_api::{Crypto as _, Device as _, Memory as _, Storage as _};

/// Poll only after request staging has ended and before publishing a result.
/// The device can service transport mailboxes but cannot reenter Core.
fn check_cancel(device: &mut (impl canokey_platform_api::Device + ?Sized)) -> Result<(), Status> {
    if device.progress() {
        Ok(())
    } else {
        Err(Status::Cancelled)
    }
}

mod adapter;
#[cfg(test)]
mod agreement;
mod applet;
pub use applet::Applet;
pub(crate) use applet::Link;
pub mod apdu;
mod attestation;
mod authentication;
#[cfg(test)]
mod cbor_skip_tests;
mod client_pin;
mod config;
mod credential;
mod credential_request;
mod crypto;
mod encoding;
mod envelope;
mod hmac_secret;
mod info;
mod install;
mod large_blob;
mod management;
mod pin;
pub(crate) mod pq;
pub(crate) mod provision;
mod registration;
mod request_decoder;
mod resident;
#[cfg(test)]
mod response_tests;
pub(crate) mod settings;
mod wire;

const MAKE_CREDENTIAL: u8 = canokey_ctap::config::Command::MakeCredential as u8;
const GET_ASSERTION: u8 = canokey_ctap::config::Command::GetAssertion as u8;
const CREDENTIAL_MANAGEMENT: u8 = canokey_ctap::config::Command::CredentialManagement as u8;
const LEGACY_CREDENTIAL_MANAGEMENT: u8 =
    canokey_ctap::config::Command::LegacyCredentialManagement as u8;
const LARGE_BLOBS: u8 = canokey_ctap::config::Command::LargeBlobs as u8;
#[cfg(test)]
const GET_INFO: u8 = canokey_ctap::config::Command::GetInfo as u8;
const CLIENT_PIN: u8 = canokey_ctap::config::Command::ClientPin as u8;
const CONFIG: u8 = canokey_ctap::config::Command::Config as u8;
pub const MAX_REQUEST: usize = crate::config::CTAP_MAX_REQUEST;
// ISO response sources use 250-byte windows. A buffered short APDU can
// return 256 bytes. HID frames the source independently.
const APDU_STREAM_CHUNK: usize = 250;
const APDU_BUFFER_BYTES: usize = 256;
/// Response bytes are either immutable or in the sole session workspace.
/// Encoding happens once; transport retries only read the prepared result.
pub enum Response {
    Error(Status),
    Pending(pq::Pending),
    Stream(usize),
    Authentication {
        prefix: usize,
        auth: usize,
        certificate: Option<(usize, usize)>,
        total: usize,
    },
    Constant(&'static [u8]),
    Prepared(usize),
    MemoryStream(usize),
    Blob {
        offset: u32,
        length: usize,
        prefix: usize,
    },
}
impl Response {
    #[inline(never)]
    pub fn len(&self) -> usize {
        match self {
            Self::Error(_) => 1,
            Self::Pending(_) => 0,
            Self::Stream(n) => *n,
            Self::Authentication { total, .. } => *total,
            Self::Constant(bytes) => bytes.len(),
            Self::Prepared(n) | Self::MemoryStream(n) => *n,
            Self::Blob { length, prefix, .. } => length + prefix,
        }
    }
    /// Pending responses also have no bytes ready to read.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    // Only ISO output applies the smaller source window.
    #[inline(never)]
    fn source_backed(&self) -> bool {
        // Ordinary CBOR becomes a memory source above the short buffer limit.
        // Packed attestation keeps its certificate in a source.
        match self {
            Self::MemoryStream(_) | Self::Stream(_) | Self::Blob { .. } => true,
            Self::Authentication {
                certificate: Some(_),
                ..
            } => true,
            Self::Authentication { total, .. } | Self::Prepared(total) => {
                *total > APDU_BUFFER_BYTES
            }
            _ => false,
        }
    }
    fn apdu_chunk(&self, length: usize) -> usize {
        if self.source_backed() {
            length.min(APDU_STREAM_CHUNK)
        } else {
            length
        }
    }
    pub fn read(
        &self,
        backing: &crate::runtime::workspace::SessionWorkspace,
        offset: usize,
        out: &mut [u8],
        storage: &mut (impl crate::platform_api::Storage + ?Sized),
    ) -> Result<(), canokey_protocol::response::StatusWord> {
        use crate::applets::read_response_chunk;
        use canokey_protocol::response::StatusWord as Sw;
        // Reading must never construct a replacement view or erase an
        // unrelated parser/primitive. Status and SELECT have no RAM backing.
        match self {
            Self::Error(error) => return read_response_chunk(&[*error as u8], 1, offset, out),
            Self::Constant(bytes) => return read_response_chunk(bytes, bytes.len(), offset, out),
            _ => {}
        }
        let (input, framing) = backing.ctap_response().ok_or(Sw::UNABLE_TO_PROCESS)?;
        let output = &framing[..crate::runtime::workspace::OUTPUT_BYTES];
        if let Self::MemoryStream(n) = *self {
            let bytes = framing.get(..n).ok_or(Sw::WRONG_LENGTH)?;
            return read_response_chunk(bytes, n, offset, out);
        }
        if let Self::Authentication {
            prefix,
            auth,
            certificate,
            total,
        } = *self
        {
            if !canokey_protocol::response::checked_window(offset, out.len(), total) {
                return Err(Sw::WRONG_LENGTH);
            }
            let cert_len = certificate.map_or(0, |(_, length)| length);
            let output_len = total - auth - cert_len;
            let split = certificate.map_or(output_len, |(at, _)| at);
            let segments = [
                &output[..prefix],
                &input[..auth],
                &output[prefix..split],
                &[],
                &output[split..output_len],
            ];
            let mut window = canokey_protocol::response::ReadWindow::new(offset, out);
            for (index, segment) in segments.iter().enumerate() {
                let length = if index == 3 { cert_len } else { segment.len() };
                let (start, dest) = window.take(length);
                if !dest.is_empty() {
                    if index == 3 {
                        canokey_ctap::response::certificate(
                            &mut adapter::Certificate(storage),
                            start as u32,
                            dest,
                        )
                        .map_err(|_| Sw::UNABLE_TO_PROCESS)?;
                    } else {
                        dest.copy_from_slice(&segment[start..start + dest.len()]);
                    }
                }
            }
            return Ok(());
        }
        if let Self::Blob {
            offset: start,
            length,
            prefix,
        } = *self
        {
            if !canokey_protocol::response::checked_window(offset, out.len(), prefix + length) {
                return Err(Sw::WRONG_LENGTH);
            }
            let head = out.len().min(prefix.saturating_sub(offset));
            if head != 0 {
                out[..head].copy_from_slice(&output[offset..offset + head]);
            }
            if head < out.len() {
                storage
                    .read_at(
                        crate::platform_api::Record::CtapLargeBlob,
                        start + (offset + head - prefix) as u32,
                        &mut out[head..],
                    )
                    .map_err(|_| Sw::UNABLE_TO_PROCESS)?;
            }
            return Ok(());
        }
        if let Self::Prepared(n) = *self {
            return read_response_chunk(output, n, offset, out);
        }
        Err(Sw::UNABLE_TO_PROCESS)
    }
}

/// Small authorization state, independent of request and response buffers.
/// Private material is wiped on applet/session reset, never persisted.
// Keep the PIN owner at the front for compact Thumb-1 field addressing. This
// explicit volatile layout is neither serialized nor exposed through a C ABI.
// Group the byte flags and place auth_response before the 8-byte-aligned
// upload state to avoid padding on 32-bit targets.
#[repr(C)]
pub struct Session {
    pin: canokey_ctap::client_pin::Session<u8>,
    pub(crate) presence: crate::runtime::presence::Request,
    pin_attempts: canokey_ctap::client_pin::retry::Attempts,
    pending_registration: registration::Pending,
    sm2: settings::Sm2,
    auth_response: Option<Response>,
    upload: large_blob::Upload,
    management: management::Cursor,
    assertion: resident::Assertion,
}
impl Default for Session {
    fn default() -> Self {
        Self::new()
    }
}
impl Session {
    pub const fn new() -> Self {
        Self {
            pin: canokey_ctap::client_pin::Session::empty(0x00),
            presence: crate::runtime::presence::Request::new(),
            pin_attempts: canokey_ctap::client_pin::retry::Attempts::new(),
            pending_registration: registration::Pending::empty(),
            sm2: settings::Sm2::DEFAULT,
            auth_response: None,
            upload: large_blob::Upload::new(),
            management: management::Cursor::new(),
            assertion: resident::Assertion::new(),
        }
    }
    /// The only way to end an authorization session. It erases every state
    /// a later command could resume, so no generation check is needed on use.
    #[inline(never)]
    pub(super) fn revoke(
        &mut self,
        p: &mut crate::platform_api::Platform<'_, impl crate::platform_api::Backends>,
    ) {
        self.assertion.clear(p.memory);
        self.management = management::Cursor::new();
        self.pin.clear(|bytes| p.memory.wipe(bytes));
        self.abort_blob(p);
    }
    pub fn execute(
        &mut self,
        command: &mut Result<Command, Status>,
        workspace: &mut crate::runtime::workspace::SessionWorkspace,
        p: &mut crate::platform_api::Platform<'_, impl crate::platform_api::Backends>,
    ) -> Response {
        if self.pending_registration.abort(p.storage) {
            workspace.wipe_active(p.memory);
        }
        let mut classic = workspace.classic_with(p.memory);
        let expired = self.expire_token(p.device.now(), p.memory);
        self.auth_response = None;
        const ASSERTION: u8 = 1;
        const MANAGEMENT: u8 = 2;
        const BLOB: u8 = 4;
        const SM2: u8 = 8;
        // CTAP 2.3 §6 ties state to the token that initialized it. Both CM
        // enumerations require a token. Only token verification sets GA's UV.
        let policy = match command {
            Ok(Command::NextAssertion) if !expired || !self.assertion.uv => ASSERTION,
            Ok(Command::Management(_)) => SM2 | if expired { 0 } else { MANAGEMENT },
            Ok(Command::LargeBlob(_)) if !expired || !self.upload.token_bound() => BLOB,
            Ok(Command::Credential(_) | Command::GetInfo) => SM2,
            _ => 0,
        };
        if policy & ASSERTION == 0 {
            self.assertion.clear(p.memory);
        }
        if policy & MANAGEMENT == 0 {
            self.management = management::Cursor::new();
        }
        if policy & BLOB == 0 {
            self.abort_blob(p);
        }
        if policy & SM2 != 0 {
            match settings::load(p) {
                Ok(config) => self.sm2 = config,
                Err(error) => {
                    self.revoke(p);
                    return Response::Error(error);
                }
            }
        }
        let result = match &mut *command {
            Ok(Command::NextAssertion) => self.credential(None, workspace, p),
            Ok(cmd @ (Command::Reset | Command::Selection)) => {
                let result = if matches!(cmd, Command::Reset) {
                    self.reset_data(p)
                } else {
                    self.wait_presence(p, false)
                };
                result.map(|()| {
                    classic.output[0] = 0x00;
                    1
                })
            }
            Ok(Command::GetInfo) => self.info(workspace, p),
            Ok(Command::GetPinRetries) => self.retries(&mut classic, p),
            Ok(Command::Credential(params)) => {
                params.scheme = params.algorithms[..params.algorithm_count]
                    .iter()
                    .find_map(|&id| credential::scheme_for_cose(id, self.sm2.algorithm));
                self.credential(Some(params), workspace, p)
            }
            Ok(Command::LargeBlob(params)) => self.large_blob(params, &mut classic, p),
            Ok(Command::Management(params)) => self.manage(params, &mut classic, p),
            Ok(Command::Config(params)) => self.configure(params, &mut classic, p),
            Ok(Command::ClientPin(params)) => self.client_pin(params, &mut classic, p),
            Ok(Command::GetKeyAgreement) => self.key_agreement(&mut classic, p),
            Err(status) => Err(*status),
        };
        // An uncertain commit may already have changed the PIN. Never retain
        // authorization from before a persistence/primitive failure.
        if result
            .as_ref()
            .is_err_and(|status| canokey_ctap::session::reset_on_error(*status as u8))
        {
            self.revoke(p);
        }
        match result {
            Ok(n) => {
                if let Some(response) = self.auth_response.take() {
                    return response;
                }
                Response::Prepared(n)
            }
            Err(status) => Response::Error(status),
        }
    }
    fn reset_data(
        &mut self,
        p: &mut crate::platform_api::Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(), Status> {
        // CTAP 2.3 §6.6. Products with USB never accept Reset over NFC,
        // even when longTouchForReset is disabled.
        if p.device.contactless() != crate::config::CTAP_NFC_ONLY {
            return Err(Status::OperationDenied);
        }
        // The power-on window applies to admission, not gesture completion.
        const RESET_WINDOW_MS: u32 = 10_000;
        if p.device.uptime_ms() > RESET_WINDOW_MS {
            return Err(Status::NotAllowed);
        }
        let policy = pin::policy(p)?;
        let long = !crate::config::CTAP_NFC_ONLY && policy.flags & pin::LONG_RESET != 0;
        self.wait_presence(p, long)?;
        self.reset_persistent(p)
    }
    fn reset_persistent(
        &mut self,
        p: &mut crate::platform_api::Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(), Status> {
        self.pending_registration.abort(p.storage);
        self.revoke(p);
        // CTAP-only reset retains attestation material and SM2 identifiers.
        for record in [
            crate::platform_api::Record::CtapMaster,
            crate::platform_api::Record::CtapCounter,
            crate::platform_api::Record::CtapPin,
            crate::platform_api::Record::CtapLargeBlob,
        ] {
            p.storage.remove(record).map_err(|_| Status::Other)?;
        }
        for index in 0..crate::platform_api::Record::CTAP_GROUPS {
            p.storage
                .remove(crate::platform_api::Record::ctap_group(index).unwrap())
                .map_err(|_| Status::Other)?;
        }
        self.pin_attempts.reset();
        Ok(())
    }
    fn wait_presence(
        &mut self,
        p: &mut crate::platform_api::Platform<'_, impl crate::platform_api::Backends>,
        long: bool,
    ) -> Result<(), Status> {
        p.device.keepalive(true);
        let result = if long {
            self.presence.wait_long(p.device)
        } else {
            self.presence.wait_result(p.device)
        };
        p.device.keepalive(false);
        result.map_err(|error| match error {
            crate::runtime::presence::Error::Cancelled => Status::Cancelled,
            crate::runtime::presence::Error::Timeout => Status::UserActionTimeout,
            crate::runtime::presence::Error::UpRequired => Status::UpRequired,
        })
    }
    #[inline(never)]
    fn info(
        &mut self,
        workspace: &mut crate::runtime::workspace::SessionWorkspace,
        p: &mut crate::platform_api::Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<usize, Status> {
        let policy = pin::policy(p)?;
        let w = workspace.classic_with(p.memory);
        let used = resident::count(&mut w.key.bytes, w.input, p)?;
        // The full CTAP framing buffer also backs longer GetInfo replies.
        let output = workspace.ctap_framing().ok_or(Status::Other)?;
        output[0] = 0;
        let n = info::encode(
            &mut output[1..],
            policy.flags,
            policy.pin_length != 0,
            policy.minimum,
            used,
            self.sm2.algorithm,
        )
        .map(|n| n + 1)
        .map_err(|_| Status::Other)?;
        self.auth_response = Some(Response::MemoryStream(n));
        Ok(n)
    }

    fn key_agreement(
        &mut self,
        w: &mut crate::runtime::workspace::Workspace,
        p: &mut crate::platform_api::Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<usize, Status> {
        use crate::platform_api::{KeyOperation, alg};
        w.clear(p.memory);
        let result = (|| {
            self.agreement_key(w, p)?;
            let n = p
                .crypto
                .key_operation(KeyOperation::Public, alg::P256, w.key, &[], w.input)
                .map_err(|_| Status::Other)?;
            if n != 64 {
                return Err(Status::Other);
            }
            check_cancel(p.device)?;
            Ok(encoding::key_agreement(
                w.output,
                (&w.input[..64]).try_into().unwrap(),
            ))
        })();
        p.memory.wipe(&mut w.key.bytes);
        p.memory.wipe(w.input);
        if result.is_err() {
            self.revoke(p);
            p.memory.wipe(w.output);
        }
        result
    }
}

// Commands share one fixed reservation. Boxing a variant would require a heap.
#[allow(clippy::large_enum_variant)]
pub enum Command {
    LargeBlob(large_blob::Parameters),
    NextAssertion,
    Reset,
    Selection,
    GetInfo,
    GetPinRetries,
    GetKeyAgreement,
    ClientPin(client_pin::Parameters),
    Config(envelope::Parameters),
    Management(envelope::Parameters),
    Credential(credential_request::Parameters),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Status {
    RequestTooLarge = canokey_ctap::status::Status::RequestTooLarge as u8,
    LargeBlobFull = canokey_ctap::status::Status::LargeBlobFull as u8,
    IntegrityFailure = canokey_ctap::status::Status::IntegrityFailure as u8,
    InvalidSequence = canokey_ctap::status::Status::InvalidSequence as u8,
    UnsupportedAlgorithm = canokey_ctap::status::Status::UnsupportedAlgorithm as u8,
    NoCredentials = canokey_ctap::status::Status::NoCredentials as u8,
    UnsupportedOption = canokey_ctap::status::Status::UnsupportedOption as u8,
    InvalidOption = canokey_ctap::status::Status::InvalidOption as u8,
    CredentialExcluded = canokey_ctap::status::Status::CredentialExcluded as u8,
    OperationDenied = canokey_ctap::status::Status::OperationDenied as u8,
    UpRequired = canokey_ctap::status::Status::UpRequired as u8,
    LimitExceeded = canokey_ctap::status::Status::LimitExceeded as u8,
    PuatRequired = canokey_ctap::status::Status::PuatRequired as u8,
    KeyStoreFull = canokey_ctap::status::Status::NoSpace as u8,
    NotAllowed = canokey_ctap::status::Status::NotAllowed as u8,
    Cancelled = canokey_ctap::status::Status::KeepaliveCancel as u8,
    UserActionTimeout = canokey_ctap::status::Status::UserActionTimeout as u8,
    UnauthorizedPermission = canokey_ctap::status::Status::UnauthorizedPermission as u8,
    PinInvalid = canokey_ctap::status::Status::PinInvalid as u8,
    PinBlocked = canokey_ctap::status::Status::PinBlocked as u8,
    PinAuthInvalid = canokey_ctap::status::Status::PinAuthInvalid as u8,
    PinAuthBlocked = canokey_ctap::status::Status::PinAuthBlocked as u8,
    PinNotSet = canokey_ctap::status::Status::PinNotSet as u8,
    PinPolicy = canokey_ctap::status::Status::PinPolicyViolation as u8,
    Other = canokey_ctap::status::Status::Internal as u8,
    InvalidCommand = canokey_ctap::status::Status::InvalidCommand as u8,
    InvalidParameter = canokey_ctap::status::Status::InvalidParameter as u8,
    InvalidLength = canokey_ctap::status::Status::InvalidLength as u8,
    UnexpectedType = canokey_ctap::status::Status::CborUnexpectedType as u8,
    InvalidCbor = canokey_ctap::status::Status::InvalidCbor as u8,
    MissingParameter = canokey_ctap::status::Status::MissingParameter as u8,
    InvalidSubcommand = canokey_ctap::status::Status::InvalidSubcommand as u8,
    UnhandledRequest = 0xf1,
}

pub struct Request {
    command: Option<u8>,
    extra: bool,
    parser: Parser,
}
impl Default for Request {
    fn default() -> Self {
        Self::new()
    }
}
impl Request {
    pub const fn new() -> Self {
        Self {
            command: None,
            extra: false,
            parser: Parser::None,
        }
    }
    pub fn consume(&mut self, mut bytes: &[u8]) {
        if self.command.is_none() {
            self.command = bytes.first().copied();
            bytes = bytes.get(1..).unwrap_or_default();
            self.parser.initialize(self.command);
        }
        match &mut self.parser {
            Parser::ClientPin(parser) => parser.consume(bytes),
            Parser::Config(parser) => parser.consume(bytes),
            Parser::LargeBlob(parser) => parser.consume(bytes),
            Parser::Credential(parser) => parser.consume(bytes),
            Parser::None => self.extra |= !bytes.is_empty(),
        }
    }
    pub(crate) fn clear(&mut self, memory: &(impl crate::platform_api::Memory + ?Sized)) {
        match &mut self.parser {
            Parser::ClientPin(p) => p.clear(memory),
            Parser::Config(p) => p.clear(memory),
            Parser::LargeBlob(p) => p.clear(memory),
            Parser::Credential(p) => p.clear(memory),
            Parser::None => {}
        }
        self.command = None;
        self.extra = false;
        self.parser = Parser::None;
    }
    #[inline(never)]
    pub fn finish(&mut self) -> Result<Command, Status> {
        let code = self.command.take();
        if let Some(command) = adapter::parameterless(code, self.extra)? {
            return Ok(command);
        }
        match code {
            Some(
                MAKE_CREDENTIAL
                | GET_ASSERTION
                | CLIENT_PIN
                | CONFIG
                | CREDENTIAL_MANAGEMENT
                | LEGACY_CREDENTIAL_MANAGEMENT
                | LARGE_BLOBS,
            ) => match &mut self.parser {
                Parser::ClientPin(parser) => parser.finish(),
                Parser::Config(parser) => parser.finish(),
                Parser::LargeBlob(parser) => parser.finish(),
                Parser::Credential(parser) => parser.finish(),
                Parser::None => Err(Status::InvalidCbor),
            },
            _ => Err(Status::UnhandledRequest),
        }
    }
}

// Command schemas alias the single session workspace, never parallel buffers.
#[allow(clippy::large_enum_variant)]
enum Parser {
    None,
    ClientPin(client_pin::Parser),
    Config(envelope::Parser),
    LargeBlob(large_blob::Parser),
    Credential(credential_request::Parser),
}

impl Parser {
    // Variants initialize in place: a const template would materialize one
    // full-enum-sized rodata copy per arm, while
    // the transient construction stack frame is freed before any crypto runs.
    // Commands sharing a schema also share its construction path; only the
    // command-specific mode changes, not the initialized parser state.
    #[inline(never)]
    fn initialize(&mut self, command: Option<u8>) {
        match command {
            Some(CLIENT_PIN) => *self = Self::ClientPin(client_pin::Parser::new()),
            Some(command @ (CREDENTIAL_MANAGEMENT | LEGACY_CREDENTIAL_MANAGEMENT | CONFIG)) => {
                *self = Self::Config(envelope::Parser::new(command))
            }
            Some(LARGE_BLOBS) => *self = Self::LargeBlob(large_blob::Parser::new()),
            Some(command @ (MAKE_CREDENTIAL | GET_ASSERTION)) => {
                *self =
                    Self::Credential(credential_request::Parser::new(command == MAKE_CREDENTIAL))
            }
            _ => *self = Self::None,
        }
    }
}

impl canokey_ctap::request::Error for Status {
    const INVALID_CBOR: Self = Self::InvalidCbor;
    const UNEXPECTED_TYPE: Self = Self::UnexpectedType;
    const INVALID_LENGTH: Self = Self::InvalidLength;
    const INVALID_PARAMETER: Self = Self::InvalidParameter;
    const MISSING_PARAMETER: Self = Self::MissingParameter;
    const LIMIT_EXCEEDED: Self = Self::LimitExceeded;
    const UNSUPPORTED_ALGORITHM: Self = Self::UnsupportedAlgorithm;
    const PIN_AUTH_INVALID: Self = Self::PinAuthInvalid;
    const UNSUPPORTED_OPTION: Self = Self::UnsupportedOption;
    const INVALID_OPTION: Self = Self::InvalidOption;
    const INTERNAL: Self = Self::Other;
}

impl canokey_ctap::request::envelope::Error for Status {
    const KEY_STORE_FULL: Self = Self::KeyStoreFull;
}
impl canokey_ctap::request::large_blob::Error for Status {
    const LARGE_BLOB_FULL: Self = Self::LargeBlobFull;
}
impl canokey_ctap::management::Error for Status {
    const NO_CREDENTIALS: Self = Self::NoCredentials;
    const PUAT_REQUIRED: Self = Self::PuatRequired;
    const INVALID_SUBCOMMAND: Self = Self::InvalidSubcommand;
    const NOT_ALLOWED: Self = Self::NotAllowed;
}
