// SPDX-License-Identifier: Apache-2.0
//! MakeCredential/GetAssertion PIN/UV admission before credential selection.
pub struct Request {
    pub make: bool,
    pub up: bool,
    pub uv: bool,
    pub resident: bool,
    pub auth_length: Option<usize>,
    pub secret: bool,
    pub large_blob_key: bool,
}
pub struct Policy {
    pub pin_set: bool,
    pub always_uv: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleError {
    PinInvalid,
    PinNotSet,
    UnsupportedOption,
    InvalidOption,
    PuatRequired,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error<E> {
    Rule(RuleError),
    Backend(E),
}
impl<E> From<RuleError> for Error<E> {
    fn from(error: RuleError) -> Self {
        Self::Rule(error)
    }
}
/// Only the serialized owner reads policy, services a credential presence probe
/// or verifies its existing token. No request/secret backing or grant is stored.
/// Authorization may be a product deadline or unit for an already bound session.
/// Returning a value means token admission succeeded, never that UP occurred.
pub trait Backend {
    type Error;
    type Authorization;
    fn policy(&mut self) -> Result<Policy, Self::Error>;
    fn presence(&mut self) -> Result<(), Self::Error>;
    fn verify(&mut self, auth_length: usize) -> Result<Self::Authorization, Self::Error>;
}
/// Pure request admission before policy IO, presence or token verification.
/// Parsed command-only option keys are rejected by the shared schema even when
/// false; these checks also protect callers with already-owned semantic fields.
#[inline]
pub fn validate(request: &Request) -> Result<(), RuleError> {
    // CTAP 2.3 §12.7 requires UP for hmac-secret even with PIN/UV authorization.
    if !request.make && (request.resident || (request.secret && !request.up)) {
        return Err(RuleError::UnsupportedOption);
    }
    if (request.make && request.large_blob_key && !request.resident)
        || (request.uv && request.auth_length.is_none())
        || (request.make && !request.up)
    {
        return Err(RuleError::InvalidOption);
    }
    Ok(())
}
#[inline]
pub fn authorize<B: Backend>(
    request: &Request,
    backend: &mut B,
) -> Result<Option<B::Authorization>, Error<B::Error>> {
    validate(request)?;
    let policy = backend.policy().map_err(Error::Backend)?;
    if request.auth_length == Some(0) {
        backend.presence().map_err(Error::Backend)?;
        return Err(if policy.pin_set {
            RuleError::PinInvalid
        } else {
            RuleError::PinNotSet
        }
        .into());
    }
    if let Some(auth_length) = request.auth_length {
        if !policy.pin_set {
            return Err(RuleError::PinNotSet.into());
        }
        return backend
            .verify(auth_length)
            .map(Some)
            .map_err(Error::Backend);
    }
    if policy.always_uv || (policy.pin_set && request.make && request.resident) {
        return Err(RuleError::PuatRequired.into());
    }
    Ok(None)
}
