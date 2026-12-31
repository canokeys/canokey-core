// SPDX-License-Identifier: Apache-2.0
//! OATH mutations coordinated with durable PASS credential references.
use crate::{
    Platform,
    applets::{
        oath::{
            self,
            credential::{Credential, Kind},
            repository::{Mac, Store},
            service::{self, CredentialId, Repository},
        },
        pass::{
            domain::{self, Slot, SlotIndex},
            service::Pass,
        },
    },
};

pub(crate) enum Error {
    Oath(oath::Error),
    Pass(domain::Error),
    NotHotp,
}

fn unlink(
    name: &[u8],
    pass: Option<&mut Pass>,
    p: &mut Platform<'_, impl crate::platform_api::Backends>,
) -> Result<CredentialId, Error> {
    let id = service::find(
        &mut Store::new(p.storage, p.memory),
        &mut Mac::new(p.crypto, p.memory),
        name,
    )
    .map_err(Error::Oath)?;
    // A slot authorizes the old secret only. If the subsequent OATH write
    // fails, the old credential remains available for explicit rebinding.
    if let Some(pass) = pass {
        pass.remove_oath(Some(id.0), p.storage, p.memory)
            .map_err(Error::Pass)?;
    }
    Ok(id)
}

pub(crate) fn put(
    record: &Credential,
    pass: Option<&mut Pass>,
    p: &mut Platform<'_, impl crate::platform_api::Backends>,
) -> Result<(), Error> {
    let existing = unlink(record.name(), pass, p);
    let mut store = Store::new(p.storage, p.memory);
    match existing {
        Ok(id) => store.replace(id, record).map_err(Error::Oath),
        Err(Error::Oath(oath::Error::Missing)) => {
            store.insert(record).map(|_| ()).map_err(Error::Oath)
        }
        Err(error) => Err(error),
    }
}

pub(crate) fn delete(
    name: &[u8],
    pass: Option<&mut Pass>,
    p: &mut Platform<'_, impl crate::platform_api::Backends>,
) -> Result<(), Error> {
    let id = unlink(name, pass, p)?;
    Store::new(p.storage, p.memory)
        .delete(id)
        .map_err(Error::Oath)
}

pub(crate) fn bind(
    pass: &mut Pass,
    index: SlotIndex,
    name: &[u8],
    enter: u8,
    p: &mut Platform<'_, impl crate::platform_api::Backends>,
) -> Result<(), Error> {
    let mut store = Store::new(p.storage, p.memory);
    let id =
        service::find(&mut store, &mut Mac::new(p.crypto, p.memory), name).map_err(Error::Oath)?;
    if store.credential_kind(id).map_err(Error::Oath)? != Kind::Hotp {
        return Err(Error::NotHotp);
    }
    // Binding needs only metadata; do not read a credential's secret key.
    pass.configure(
        index,
        Slot::Oath {
            id: id.0,
            name,
            enter,
        },
        p.storage,
        p.memory,
    )
    .map_err(Error::Pass)
}
