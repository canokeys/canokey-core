// SPDX-License-Identifier: Apache-2.0
//! ADMIN vendor boot handoff (`FF FF P2`, recovery payload, ADMIN grant).
//!
//! P2 is a bit set. The target bit selects the mask-ROM USB loader or the
//! product's resident bootloader (CKBL on CanoKey Air). The clear bit also
//! erases the configuration page, so the next application start formats
//! storage. Bit 1 stays reserved: development firmware used P2 = 0x02 to lock
//! a card permanently, and a current host must never send it to such a card.
use crate::{Platform, runtime::config};
use canokey_platform_api::{Device as _, contracts::BootError};
use canokey_protocol::response::StatusWord as Sw;

const CLEAR_CONFIG: u8 = 0x01;
const RESIDENT_BOOTLOADER: u8 = 0x04;

/// Commit the requested handoff. Neither target resets here: the ROM loader
/// runs at the next power-on, and the resident bootloader after the response.
pub(super) fn handoff(
    p2: u8,
    p: &mut Platform<'_, impl crate::platform_api::Backends>,
) -> Result<u32, Sw> {
    if p2 & !(CLEAR_CONFIG | RESIDENT_BOOTLOADER) != 0 {
        return Err(Sw::WRONG_P1P2);
    }
    let clear = p2 & CLEAR_CONFIG != 0;
    let word = if p2 & RESIDENT_BOOTLOADER != 0 {
        // A torn configuration must not strand the app before NFC startup.
        // Commit download mode first. The platform resets after the reply.
        p.device.return_to_bootloader().map_err(|e| match e {
            BootError::Absent => Sw::WRONG_P1P2,
            BootError::Locked => Sw::CONDITIONS_NOT_SATISFIED,
            BootError::Write => Sw::UNABLE_TO_PROCESS,
        })?;
        if !clear {
            return Ok(0);
        }
        config::ERASED_WORD
    } else {
        p.device.recovery_word().ok_or(Sw::UNABLE_TO_PROCESS)?
    };
    let result = config::recovery(p.storage, word, clear);
    config::notify(p);
    result.map(|()| 0).map_err(|_| Sw::UNABLE_TO_PROCESS)
}
