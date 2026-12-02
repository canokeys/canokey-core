// SPDX-License-Identifier: Apache-2.0
//! Safe independent core; all C ABI and raw pointer access lives in ffi.
#![no_std]
#![forbid(unsafe_code)]

#[cfg_attr(not(feature = "ctap"), allow(dead_code))]
pub(crate) mod release {
    include!(concat!(env!("OUT_DIR"), "/release_versions.rs"));
}
pub mod applets;
pub mod config;
pub mod platform_api;
pub mod runtime;
pub use platform_api::Platform;
pub use runtime::engine::{Core, Reply};

#[cfg(any(feature = "admin", feature = "pass", feature = "oath"))]
mod flows;

#[cfg(any(
    feature = "admin",
    feature = "oath",
    feature = "openpgp",
    feature = "piv",
    feature = "ctap"
))]
mod mechanisms;
