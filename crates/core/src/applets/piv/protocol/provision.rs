// SPDX-License-Identifier: Apache-2.0
//! Persistent initialization and reset, preserving the F9 attestation identity.
use super::*;

// Durable restart marker. Write the pending operation before erasing records;
// publish COMPLETE only after every write succeeds. Installation can then resume
// the same operation without mistaking a damaged existing card for a new one.
const RESET_PENDING: u8 = 0;
const COMPLETE: u8 = 1;
const INSTALL_PENDING: u8 = 2;
// Offsets in the complete stored TLVs below, excluding tag/length bytes from
// the mutable ranges: CCC F0 card identifier (21 bytes), CHUID 34 GUID (16 bytes).
const CCC_CARD_ID: core::ops::Range<usize> = 4..25;
const CHUID_GUID: core::ops::Range<usize> = 31..47;

impl Piv {
    pub(crate) fn reset_persistent(
        &mut self,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(), Sw> {
        Self::provision(&mut self.pins, &mut self.config, RESET_PENDING, p)
    }

    #[cfg(feature = "admin")]
    pub(crate) fn admin_reset(
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(), Sw> {
        // ADMIN has already closed the selected session. No PIV session is needed.
        Self::provision(
            &mut Pins::new(),
            &mut [0; repo::CONFIG_BYTES],
            RESET_PENDING,
            p,
        )
    }

    #[cfg(feature = "admin")]
    pub(crate) fn factory_reset(
        workspace: &mut SessionWorkspace,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(), Sw> {
        // The device reset record already guarantees replay, even if the
        // previous algorithm mapping or PIV provision marker was damaged.
        Self::defaults(Some(&mut Pins::new()), true, p)?;

        // The F9 label and policies share a record with the issuer key.
        // Republish only if needed, using the atomic label-change path.
        let id = repo::ATTESTATION_KEY;
        let mut m = [0; repo::META];
        repo::read_meta(id, p, &mut m)?;
        let defaults = [policy::PIN_NEVER, policy::TOUCH_NEVER, 0];
        if m[repo::PIN_POLICY..] != defaults {
            m[repo::PIN_POLICY..].copy_from_slice(&defaults);
            repo::save_name(id, &m, &mut workspace.classic_with(p.memory).key.bytes, p)?;
        }
        Ok(())
    }

    // Boot needs only the two persistent fields. Leave the session and
    // its command/response buffers unconstructed until SELECT.
    pub(crate) fn initialize(
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(), Sw> {
        Self::load_state(&mut Pins::new(), &mut [0; repo::CONFIG_BYTES], p)
    }

    pub fn install(
        &mut self,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(), Sw> {
        Self::load_state(&mut self.pins, &mut self.config, p)
    }

    fn load_state(
        pins: &mut Pins,
        config: &mut [u8; repo::CONFIG_BYTES],
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(), Sw> {
        pins.install(p)?;
        let mut status = [0; 1];
        let state = match p.storage.load(Record::PivProvision, &mut status) {
            Ok(1) if matches!(status[0], COMPLETE | RESET_PENDING | INSTALL_PENDING) => status[0],
            Err(StorageError::Missing) => {
                // Missing completion metadata must not erase an established card.
                // Management, mapping, keys and objects are contiguous.
                for id in Record::PivManagement.id()..Record::PivProvision.id() {
                    if !matches!(
                        p.storage.size(Record::from_id(id).unwrap()),
                        Err(StorageError::Missing)
                    ) {
                        return Err(Sw::UNABLE_TO_PROCESS);
                    }
                }
                INSTALL_PENDING
            }
            _ => return Err(Sw::UNABLE_TO_PROCESS),
        };
        Self::provision(pins, config, state, p)
    }

    fn provision(
        pins: &mut Pins,
        config: &mut [u8; repo::CONFIG_BYTES],
        state: u8,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(), Sw> {
        // PIV-only resets require and retain the stored mapping.
        let create_config = match p.storage.load(Record::PivConfig, config) {
            Ok(repo::CONFIG_BYTES) if repo::config_valid(config) => false,
            Err(StorageError::Missing) if state == INSTALL_PENDING => true,
            _ => return Err(Sw::UNABLE_TO_PROCESS),
        };
        if state == COMPLETE {
            return Ok(());
        }
        p.storage
            .replace(Record::PivProvision, &[state])
            .map_err(repo::space)?;
        if create_config {
            *config = repo::DEFAULT_CONFIG;
        }
        Self::defaults((state == RESET_PENDING).then_some(pins), create_config, p)
    }

    fn defaults(
        reset_pins: Option<&mut Pins>,
        create_config: bool,
        p: &mut Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(), Sw> {
        // Skip F9 and replace CCC and CHUID in place. Removing the default
        // objects first would require two temporary creations and renames.
        const F9_KEY: Record = repo::KEYS[repo::ATTESTATION_KEY];
        const F9_CERT: Record = repo::OBJECTS[repo::ATTESTATION_KEY];
        const CCC: Record = repo::OBJECTS[repo::CAPABILITY_OBJECT_INDEX];
        const CHUID: Record = repo::OBJECTS[repo::CHUID_OBJECT_INDEX];
        for id in Record::PivKey0.id()..Record::PivProvision.id() {
            let record = Record::from_id(id).unwrap();
            if !matches!(record, F9_KEY | F9_CERT | CCC | CHUID) {
                p.storage.remove(record).map_err(repo::io)?;
            }
        }
        let mut m = repo::management_record(policy::TOUCH_NEVER, &repo::DEFAULT_MGMT);
        let r = p
            .storage
            .replace(Record::PivManagement, &m)
            .map_err(repo::space);
        p.memory.wipe(&mut m);
        r?;
        // Card Capability Container (CCC): F0 identifier, F1/F2 version 2.1,
        // F5 data-model number 10; remaining optional fields are empty.
        let mut ccc = [
            0x53, 0x33, 0xf0, 0x15, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf1, 0x01, 0x21,
            0xf2, 0x01, 0x21, 0xf3, 0x00, 0xf4, 0x01, 0x00, 0xf5, 0x01, 0x10, 0xf6, 0x00, 0xf7,
            0x00, 0xfa, 0x00, 0xfb, 0x00, 0xfc, 0x00, 0xfd, 0x00, 0xfe, 0x00,
        ];
        p.crypto
            .random(&mut ccc[CCC_CARD_ID])
            .map_err(|_| Sw::UNABLE_TO_PROCESS)?;
        p.storage.replace(CCC, &ccc).map_err(repo::space)?;
        // Cardholder Unique Identifier (CHUID): fixed FASC-N (30), random GUID
        // (34), expiration date 20500101 (35), empty issuer signature (3E),
        // and error-detection code (FE). The outer 53 wraps the object content.
        let mut chuid = [
            0x53, 0x3b, 0x30, 0x19, 0xd4, 0xe7, 0x39, 0xda, 0x73, 0x9c, 0xed, 0x39, 0xce, 0x73,
            0x9d, 0x83, 0x68, 0x58, 0x21, 0x08, 0x42, 0x10, 0x84, 0x21, 0xc8, 0x42, 0x10, 0xc3,
            0xeb, 0x34, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x35, 0x08, 0x32, 0x30, 0x35, 0x30, 0x30, 0x31, 0x30,
            0x31, 0x3e, 0x00, 0xfe, 0x00,
        ];
        p.crypto
            .random(&mut chuid[CHUID_GUID])
            .map_err(|_| Sw::UNABLE_TO_PROCESS)?;
        p.storage.replace(CHUID, &chuid).map_err(repo::space)?;
        if let Some(pins) = reset_pins {
            pins.defaults(super::super::pin::RETRIES, super::super::pin::RETRIES, p)?;
        }
        if create_config {
            p.storage
                .replace(Record::PivConfig, &repo::DEFAULT_CONFIG)
                .map_err(repo::space)?;
        }
        p.storage
            .replace(Record::PivProvision, &[COMPLETE])
            .map_err(repo::space)
    }
}
