// SPDX-License-Identifier: Apache-2.0
//! Incremental native hashes. The caller supplies exclusive, 8-byte aligned
//! HASH_STATE_BYTES storage and serializes init, updates and final or abort.
//! Keep the C entrypoints for native callers and the profile fixture.
use canokey_platform_api::HASH_STATE_BYTES;
use core::ffi::c_void;

const SHA256_BYTES: usize = 32;
const SHA384_BYTES: usize = 48;

unsafe extern "C" {
    fn memzero(state: *mut c_void, length: usize);
    fn sha256_init(state: *mut c_void);
    fn sha256_update(state: *mut c_void, input: *const u8, length: usize);
    fn sha256_final(state: *mut c_void, output: *mut u8);
}

#[cfg(target_os = "none")]
unsafe extern "C" {
    fn ck_platform_sha384_init(state: *mut c_void);
    fn sha512_update(state: *mut c_void, input: *const u8, length: usize);
    fn ck_platform_sha384_final(state: *mut c_void, output: *mut u8);
}

// Host PSA owns an operation handle and can fail at each step.
#[cfg(not(target_os = "none"))]
unsafe extern "C" {
    fn ck_psa_digest_abort(state: *mut c_void);
    fn ck_psa_sha384_init(state: *mut c_void) -> i32;
    fn ck_psa_sha384_update(state: *mut c_void, input: *const u8, length: usize) -> i32;
    fn ck_psa_sha384_final(state: *mut c_void, output: *mut u8, capacity: usize) -> i32;
}

#[unsafe(no_mangle)]
pub(super) unsafe extern "C" fn ck_digest_init(state: *mut c_void) -> i32 {
    unsafe {
        memzero(state, HASH_STATE_BYTES);
        sha256_init(state);
    }
    0
}

#[unsafe(no_mangle)]
pub(super) unsafe extern "C" fn ck_digest_update(
    state: *mut c_void,
    input: *const u8,
    length: usize,
) -> i32 {
    unsafe { sha256_update(state, input, length) };
    0
}

#[unsafe(no_mangle)]
pub(super) unsafe extern "C" fn ck_digest_final(
    state: *mut c_void,
    output: *mut u8,
    capacity: usize,
) -> i32 {
    if capacity < SHA256_BYTES {
        return -1;
    }
    unsafe {
        sha256_final(state, output);
        memzero(state, HASH_STATE_BYTES);
    }
    0
}

#[unsafe(no_mangle)]
pub(super) unsafe extern "C" fn ck_digest_abort(state: *mut c_void) -> i32 {
    unsafe {
        #[cfg(not(target_os = "none"))]
        ck_psa_digest_abort(state);
        memzero(state, HASH_STATE_BYTES);
    }
    0
}

#[unsafe(no_mangle)]
pub(super) unsafe extern "C" fn ck_sha384_init(state: *mut c_void) -> i32 {
    #[cfg(target_os = "none")]
    unsafe {
        ck_platform_sha384_init(state);
        0
    }
    #[cfg(not(target_os = "none"))]
    unsafe {
        ck_psa_sha384_init(state)
    }
}

#[unsafe(no_mangle)]
pub(super) unsafe extern "C" fn ck_sha384_update(
    state: *mut c_void,
    input: *const u8,
    length: usize,
) -> i32 {
    #[cfg(target_os = "none")]
    unsafe {
        sha512_update(state, input, length);
        0
    }
    #[cfg(not(target_os = "none"))]
    unsafe {
        ck_psa_sha384_update(state, input, length)
    }
}

#[unsafe(no_mangle)]
pub(super) unsafe extern "C" fn ck_sha384_final(
    state: *mut c_void,
    output: *mut u8,
    capacity: usize,
) -> i32 {
    if capacity < SHA384_BYTES {
        return -1;
    }
    #[cfg(target_os = "none")]
    unsafe {
        ck_platform_sha384_final(state, output);
        0
    }
    #[cfg(not(target_os = "none"))]
    unsafe {
        ck_psa_sha384_final(state, output, SHA384_BYTES)
    }
}
