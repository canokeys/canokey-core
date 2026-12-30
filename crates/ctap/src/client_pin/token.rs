// SPDX-License-Identifier: Apache-2.0
//! Token owner, shared admission and clocks; products lend primitive capabilities.
mod state;
pub use state::Token;

/// Evidence that the synchronous request passed scope and MAC admission.
/// This value has no secret backing and cannot be constructed or cloned by an
/// adapter. The serialized operation retains exclusive ownership of its token
/// until final RP/lifetime admission; this receipt is never session state.
///
/// ```compile_fail
/// use canokey_ctap::client_pin::token::VerifiedRequest;
/// let forged = VerifiedRequest { _private: () };
/// ```
pub struct VerifiedRequest {
    _private: (),
}

#[derive(Clone, Copy)]
pub enum MissingRp {
    Allow,
    Deny,
}

/// RP hashes are public metadata. The comparator lets a product retain its
/// selected constant-time primitive; token material is lent only to MAC work.
pub struct Scope<'a> {
    pub granted: u16,
    pub required: u16,
    pub bound_rp: Option<&'a [u8; 32]>,
    pub requested_rp: Option<&'a [u8; 32]>,
    pub missing_rp: MissingRp,
}
impl Scope<'_> {
    /// Pure permission/RP admission. This does not authenticate a request or
    /// refresh use. A deferred management operation calls it again only after
    /// its authenticated request has resolved the stored credential RP.
    pub fn allows(&self, equal: impl FnOnce(&[u8], &[u8]) -> bool) -> bool {
        self.permission_allowed() && self.rp_allowed(equal)
    }

    fn permission_allowed(&self) -> bool {
        self.required != 0x00 && self.granted & self.required == self.required
    }
    fn rp_allowed(&self, equal: impl FnOnce(&[u8], &[u8]) -> bool) -> bool {
        match (self.bound_rp, self.requested_rp) {
            (None, _) => true,
            (Some(bound), Some(requested)) => equal(bound, requested),
            (Some(_), None) => matches!(self.missing_rp, MissingRp::Allow),
        }
    }
}
#[derive(Debug, PartialEq, Eq)]
pub enum Error<E> {
    Scope,
    Mac(E),
}

/// Admit all requested permission bits and RP scope before verifying the MAC.
/// A successful return authorizes the owner to commit usage/RP metadata only
/// after any deferred credential-RP resolution also succeeds. Closures are
/// synchronous and must not reenter the application or retain loans.
#[inline]
pub fn authorize<E>(
    scope: Scope<'_>,
    verify: impl FnOnce() -> Result<(), E>,
    equal: impl FnOnce(&[u8], &[u8]) -> bool,
) -> Result<(), Error<E>> {
    if !scope.allows(equal) {
        return Err(Error::Scope);
    }
    verify().map_err(Error::Mac)
}

/// USB initial and rolling use limit (CTAP 2.3 §6.5.2.1).
pub const IDLE_MS: u32 = 30_000;
/// NFC initial and rolling use limit, selected at issuance.
pub const NFC_IDLE_MS: u32 = 19_800;
/// Maximum time since issuance, independent of successful use.
pub const LIFETIME_MS: u32 = 600_000;

/// Remaining time with the USB idle limit. For a session-owned token use
/// [Token::remaining_ms] to honor the issuing transport across clock wrap.
#[inline]
pub fn lifetime_remaining(now: u32, issued: u32, last_used: u32) -> Option<u32> {
    remaining_with_idle(now, issued, last_used, IDLE_MS)
}

#[inline]
fn remaining_with_idle(now: u32, issued: u32, last_used: u32, idle_ms: u32) -> Option<u32> {
    let idle = remaining_ms(now, last_used, idle_ms)?;
    let absolute = remaining_ms(now, issued, LIFETIME_MS)?;
    Some(idle.min(absolute))
}

/// Remaining milliseconds in a wrapping clock window. Products choose origins,
/// limits and whether successful use refreshes or disables a window. The exact
/// limit is expired; this function never mutates or revokes owner state.
#[inline]
pub fn remaining_ms(now: u32, started: u32, limit_ms: u32) -> Option<u32> {
    let elapsed = now.wrapping_sub(started);
    if elapsed >= limit_ms {
        None
    } else {
        Some(limit_ms - elapsed)
    }
}

/// Successful UP consumes only the product-selected permissions. Native grants
/// and optional standard permissions are retained only when explicitly selected.
#[inline]
pub fn after_presence(granted: u16, retained: u16) -> u16 {
    granted & retained
}
