// SPDX-License-Identifier: Apache-2.0
//! Product-independent CTAP contracts; applications own storage and backing.
#![no_std]
#![forbid(unsafe_code)]

pub mod attestation;
pub mod authorization;
pub mod client_pin;
pub mod config;
pub mod credential;
pub mod extensions;
pub mod platform_api;
pub mod presence;
pub mod provision;
pub mod registration;
pub mod request;
pub mod resident;
pub mod response;
pub mod selection;
pub mod session;
pub mod settings;
pub mod signing;
pub mod status;
#[cfg(feature = "streaming")]
pub mod streaming;
pub mod workspace;

pub mod info;
pub mod management;
#[cfg(feature = "schema")]
extern crate std;
#[cfg(feature = "schema")]
pub mod schema;
