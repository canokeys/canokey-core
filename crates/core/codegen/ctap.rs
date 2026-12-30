// SPDX-License-Identifier: Apache-2.0
// Product capabilities; the shared host compiler owns GetInfo wire structure.
pub fn generate_info(firmware: u32) {
    use crate::config::{CTAP_NFC_ONLY, authenticator_config};
    use canokey_ctap::credential::Scheme;
    use canokey_ctap::schema::{Algorithm, Boolean, Field, get_info};
    let transports: &[&str] = match (cfg!(feature = "ctap-nfc"), cfg!(feature = "ctap-usb")) {
        (true, true) => &["nfc", "usb"],
        (true, false) => &["nfc"],
        (false, _) => &["usb"],
    };
    let algorithms: Vec<_> = [
        Scheme::P256,
        Scheme::Ed25519,
        Scheme::P384,
        Scheme::Ed448,
        Scheme::MlDsa65,
        Scheme::MlDsa44,
        Scheme::MlDsa87,
        Scheme::Sm2,
        Scheme::Esp256,
        Scheme::Esp384,
        Scheme::Ed25519Explicit,
    ]
    .into_iter()
    .map(|scheme| match scheme {
        Scheme::Sm2 => Algorithm::Configured,
        _ => Algorithm::Fixed(scheme.fixed_cose().expect("standard credential scheme")),
    })
    .collect();
    let mut fields = vec![
        Field::Versions(&[]),
        Field::Extensions(&[
            "credBlob",
            "credProtect",
            "hmac-secret",
            "hmac-secret-mc",
            "largeBlobKey",
            "minPinLength",
            "thirdPartyPayment",
        ]),
        Field::Aaguid,
        Field::Options(&[
            ("rk", Boolean::Fixed(true)),
            ("alwaysUv", Boolean::AlwaysUv),
            ("credMgmt", Boolean::Fixed(true)),
            ("authnrCfg", Boolean::Fixed(true)),
            ("clientPin", Boolean::ClientPin),
            ("largeBlobs", Boolean::Fixed(true)),
            ("pinUvAuthToken", Boolean::Fixed(true)),
            ("setMinPINLength", Boolean::Fixed(true)),
            ("makeCredUvNotRqd", Boolean::MakeCredUvNotRqd),
        ]),
        Field::MaxMessageSize(
            u16::try_from(crate::config::CTAP_MAX_REQUEST).expect("CTAP maximum message size"),
        ),
        Field::PinUvAuthProtocols,
        Field::MaxCredentialCountInList(16),
        Field::MaxCredentialIdLength(34),
        Field::Transports(transports),
        Field::Algorithms(&algorithms),
        Field::MaxSerializedLargeBlobArray(4096),
        Field::ForcePinChange,
        Field::MinimumPinLength,
        Field::FirmwareVersion(firmware),
        Field::MaxCredBlobLength(32),
        Field::MaxRpIdsForSetMinPinLength(4),
        Field::RemainingDiscoverableCredentials,
        Field::AttestationFormats(&["packed"]),
    ];
    if !CTAP_NFC_ONLY {
        fields.push(Field::LongTouchForReset);
    }
    let commands: Vec<_> = authenticator_config::SUPPORTED.collect();
    fields.extend([
        Field::TransportsForReset(if CTAP_NFC_ONLY { &["nfc"] } else { &["usb"] }),
        Field::MaxPinLength(63),
        Field::AuthenticatorConfigCommands(&commands),
    ]);
    let source = get_info(&fields);
    let path = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    std::fs::write(path.join("ctap_info.rs"), source).unwrap();
}
