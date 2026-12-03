// SPDX-License-Identifier: Apache-2.0
//! Certificate windows borrow product backing only for the synchronous read.
use crate::platform_api::Certificate;

pub mod auth_data;
pub mod credential;
pub mod encoding;
pub mod extensions;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadError<E> {
    Source(E),
    Length,
}

/// Read the entire window before the caller publishes it.
pub fn certificate<S: Certificate>(
    source: &mut S,
    offset: u32,
    output: &mut [u8],
) -> Result<(), ReadError<S::Error>> {
    let count = source.read(offset, output).map_err(ReadError::Source)?;
    if count != output.len() {
        Err(ReadError::Length)
    } else {
        Ok(())
    }
}
