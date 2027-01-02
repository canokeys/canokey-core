// SPDX-License-Identifier: Apache-2.0
//! Cross-applet ADMIN actions and their status-word mapping.
#[cfg(feature = "admin")]
use super::RegistryView;
use super::Sw;

#[cfg(all(feature = "admin", feature = "ctap"))]
use super::ctap;
#[cfg(feature = "admin")]
use super::{Header, Platform, admin};

#[cfg(feature = "admin")]
impl RegistryView<'_> {
    #[inline(never)]
    pub(super) fn restore_defaults(
        &mut self,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(), Sw> {
        // Both entrypoints read back the committed identity before erasing anything.
        let identity =
            crate::runtime::config::pending_reset(p.storage).map_err(|_| Sw::UNABLE_TO_PROCESS)?;
        let Some(identity) = identity else {
            return if self.admin.resetting {
                Err(Sw::UNABLE_TO_PROCESS)
            } else {
                Ok(())
            };
        };
        self.admin.resetting = true;
        crate::flows::factory_reset::run(
            identity,
            pass_arg!(self),
            #[cfg(feature = "ctap")]
            self.ctap,
            self.workspace,
            p,
        )
        .map_err(flow_status)?;
        self.admin.resetting = false;
        Ok(())
    }

    #[inline(never)]
    pub(super) fn finish_admin(
        &mut self,
        h: Header,
        le: u32,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(u32, Sw), Sw> {
        let pass = pass_arg!(self);
        match self.admin.finish(
            h,
            le,
            &mut self.grants,
            pass,
            p,
            &mut self.workspace.classic_with(p.memory),
        )? {
            admin::Action::Response(n) => return Ok((n, Sw::SUCCESS)),
            #[cfg(feature = "ctap")]
            admin::Action::InstallFidoKey(mut key) => ctap::provision::install_key(
                &mut key,
                &mut self.workspace.classic_with(p.memory),
                p,
            )
            .map_err(admin::provision_error)?,
            #[cfg(feature = "ctap")]
            admin::Action::ResetCtap => {
                crate::flows::factory_reset::ctap(self.ctap, self.workspace, p)
                    .map_err(flow_status)?
            }
            #[cfg(feature = "ndef")]
            admin::Action::ResetNdef => {
                crate::flows::factory_reset::ndef(p).map_err(flow_status)?
            }
            #[cfg(feature = "openpgp")]
            admin::Action::ResetOpenPgp => {
                // ADMIN selection already revoked the OpenPGP session. Keep
                // the clear operation's workspace wipe without constructing
                // a temporary applet whose session state is never observed.
                crate::flows::factory_reset::openpgp(self.workspace, p).map_err(flow_status)?;
            }
            #[cfg(feature = "oath")]
            admin::Action::ResetOath => {
                // Same reasoning: OATH RAM state cannot be live here.
                let pass = pass_arg!(self);
                crate::flows::factory_reset::oath(pass, p).map_err(flow_status)?;
            }
            #[cfg(feature = "piv")]
            admin::Action::ResetPiv => {
                crate::flows::factory_reset::piv(p).map_err(flow_status)?;
            }
            admin::Action::FactoryReset => {
                #[cfg(feature = "pass")]
                self.output.inhibit(true, p.memory);
                if !crate::runtime::presence::strong(p.device) {
                    return Err(Sw::SECURITY_STATUS_NOT_SATISFIED);
                }
                #[cfg(feature = "ctap")]
                self.ctap.revoke(p);
                self.reset_sessions(p);
                #[cfg(feature = "piv")]
                crate::applets::piv::Piv::check_factory_reset(p)?;
                use crate::runtime::config;
                self.admin.resetting = true;
                match config::begin_reset(p.storage) {
                    Ok(()) => (),
                    // Admission failed before any mutation. Other errors can
                    // signal a lost acknowledgement after publication.
                    Err(crate::platform_api::StorageError::NoSpace) => {
                        self.admin.resetting = false;
                        return Err(Sw::NOT_ENOUGH_MEMORY);
                    }
                    Err(_) => return Err(Sw::UNABLE_TO_PROCESS),
                }
                self.restore_defaults(p)?;
                config::notify(p);
            }
        }
        Ok((0, Sw::SUCCESS))
    }
}

#[cfg(any(feature = "admin", feature = "pass"))]
pub(super) fn flow_status(error: crate::flows::Error) -> Sw {
    use crate::flows::Error;
    match error {
        #[cfg(feature = "admin")]
        Error::Reset => Sw::UNABLE_TO_PROCESS,
        Error::Pass(e) => crate::applets::pass::status(e),
        #[cfg(feature = "oath")]
        Error::Oath(e) => crate::applets::oath::protocol::status(e),
        #[cfg(all(feature = "admin", feature = "openpgp"))]
        Error::OpenPgp(e) => e.into(),
        #[cfg(all(feature = "pass", feature = "oath"))]
        Error::Output => Sw::WRONG_LENGTH,
    }
}
