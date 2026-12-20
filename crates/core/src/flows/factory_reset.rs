// SPDX-License-Identifier: Apache-2.0
//! Persistent reset orchestration. Runtime revokes sessions and verifies presence.
use super::Error;
use crate::{
    Platform,
    applets::{admin::pin, pass::service::Pass},
    runtime::{config, workspace::SessionWorkspace},
};
#[cfg(feature = "openpgp")]
use canokey_platform_api::Memory as _;
use canokey_platform_api::Storage as _;
#[cfg(feature = "ctap")]
pub fn ctap(
    ctap: &mut crate::applets::ctap::Applet,
    workspace: &mut SessionWorkspace,
    p: &mut Platform<'_, impl crate::platform_api::Backends>,
) -> Result<(), Error> {
    ctap.reset_persistent(workspace, p)
        .map_err(|_| Error::Reset)
}
#[cfg(feature = "ndef")]
pub fn ndef(p: &mut Platform<'_, impl crate::platform_api::Backends>) -> Result<(), Error> {
    crate::applets::ndef::reset_persistent(p).map_err(|_| Error::Reset)
}
#[cfg(feature = "openpgp")]
pub fn openpgp(
    workspace: &mut SessionWorkspace,
    p: &mut Platform<'_, impl crate::platform_api::Backends>,
) -> Result<(), Error> {
    let workspace = workspace.classic_with(p.memory);
    p.memory.wipe(&mut workspace.key.bytes);
    p.memory.wipe(workspace.input);
    crate::applets::openpgp::repository::reset(p).map_err(Error::OpenPgp)
}
#[cfg(feature = "piv")]
pub fn piv(p: &mut Platform<'_, impl crate::platform_api::Backends>) -> Result<(), Error> {
    crate::applets::piv::Piv::admin_reset(p).map_err(|_| Error::Reset)
}
#[cfg(feature = "oath")]
pub fn oath(
    pass: Option<&mut Pass>,
    p: &mut Platform<'_, impl crate::platform_api::Backends>,
) -> Result<(), Error> {
    // Remove keyboard references first, so a partial OATH reset cannot leave
    // PASS pointing at an erased or subsequently reused credential record.
    if let Some(pass) = pass {
        pass.remove_oath(None, p.storage, p.memory)
            .map_err(Error::Pass)?;
    }
    crate::applets::oath::repository::reset(p.storage, p.crypto, p.memory).map_err(Error::Oath)
}
/// Only a validated reset record can enter this flow.
/// No applet may serve requests until the final removal succeeds.
pub fn run(
    identity: config::ResetIdentity,
    pass: Option<&mut Pass>,
    #[cfg(feature = "ctap")] ctap: &mut crate::applets::ctap::Applet,
    #[cfg_attr(
        not(any(feature = "ctap", feature = "openpgp", feature = "piv")),
        allow(unused_variables)
    )]
    workspace: &mut SessionWorkspace,
    p: &mut Platform<'_, impl crate::platform_api::Backends>,
) -> Result<(), Error> {
    // Reclaim resident groups, largeBlob and ordinary PIV keys and objects
    // before replacing defaults. Standalone resets keep their algorithm IDs.
    #[cfg(feature = "ctap")]
    {
        self::ctap(ctap, workspace, p)?;
        p.storage
            .remove(crate::platform_api::Record::CtapSm2)
            .map_err(|_| Error::Reset)?;
    }
    #[cfg(feature = "piv")]
    crate::applets::piv::Piv::factory_reset(workspace, p).map_err(|_| Error::Reset)?;
    #[cfg(feature = "oath")]
    oath(None, p)?;
    #[cfg(feature = "openpgp")]
    openpgp(workspace, p)?;
    #[cfg(feature = "ndef")]
    ndef(p)?;
    if let Some(pass) = pass {
        pass.restore_defaults(p.storage, p.memory)
            .map_err(Error::Pass)?;
    }
    identity.restore(p.storage).map_err(|_| Error::Reset)?;
    pin::factory_reset(p).map_err(|_| Error::Reset)?;
    p.storage
        .remove(crate::platform_api::Record::FactoryReset)
        .map_err(|_| Error::Reset)
}

#[cfg(all(
    test,
    feature = "pass",
    feature = "oath",
    feature = "ctap",
    feature = "piv",
    feature = "openpgp",
    feature = "ndef",
    any(not(feature = "static-backend"), feature = "dynamic-backend")
))]
mod tests;
