// SPDX-License-Identifier: Apache-2.0
#[cfg(feature = "piv")]
use canokey_platform_api::mlkem;
use canokey_platform_api::{
    CRYPTO_SCRATCH_BYTES, CryptoError, CryptoScratch, STREAM_DATA_ALIGN, STREAM_DATA_BYTES,
    StreamOperation, alg, mldsa,
};

const PUBLIC: u8 = 0x01;
const SIGNING: u8 = 0x02;
const SIGNATURE: u8 = 0x03;
#[cfg(feature = "piv")]
const DECAPSULATING: u8 = 0x04;
const MLDSA_PENDING: u8 = 0x05;
const MLDSA_MU: u8 = 0x06;
const CLASSIC_SEED_BYTES: usize = 32;
const CLASSIC_SIGNATURE_BYTES: usize = 64;
const SM2_ID_MAX_BYTES: usize = 32;

#[repr(C)]
struct State {
    kind: u8,
    alg: u8,
    remaining: u16,
    position: u16,
    length: u16,
}

const _: () = {
    assert!(core::mem::align_of::<CryptoScratch>() == STREAM_DATA_ALIGN);
    assert!(STREAM_DATA_BYTES % core::mem::align_of::<State>() == 0);
    assert!(STREAM_DATA_BYTES + core::mem::size_of::<State>() <= CRYPTO_SCRATCH_BYTES);
};

unsafe extern "C" {
    fn ck_stream_abort(data: *mut u8, alg: u8, kind: u8);
    fn ck_stream_output(data: *const u8, alg: u8, kind: u8) -> *const u8;
    fn ck_stream_refill(data: *mut u8, alg: u8, kind: u8, remaining: usize) -> i32;
    fn ck_stream_public_init(alg: u8, data: *mut u8, seed: *const u8) -> i32;
    fn ck_stream_sign_init(alg: u8, data: *mut u8, seed: *const u8, defer_context: bool) -> i32;
    fn ck_stream_sm2_identity(data: *mut u8, input: *const u8, n: usize) -> i32;
    fn ck_stream_sign_update(data: *mut u8, alg: u8, input: *const u8, n: usize) -> i32;
    #[cfg(feature = "piv")]
    fn ck_stream_mldsa_mu_update(data: *mut u8, offset: usize, input: *const u8, n: usize);
    fn ck_stream_sign_final(data: *mut u8, alg: u8, total: usize, external_mu: bool) -> i32;
    #[cfg(feature = "piv")]
    fn ck_stream_decapsulate_init(data: *mut u8, seed: *const u8);
    #[cfg(feature = "piv")]
    fn ck_stream_decapsulate_update(data: *mut u8, offset: usize, input: *const u8, n: usize);
    #[cfg(feature = "piv")]
    fn ck_stream_decapsulate_final(data: *mut u8, alg: u8, out: *mut u8) -> i32;
}

fn parts(scratch: &mut CryptoScratch) -> (*mut u8, &mut State) {
    let data = scratch.as_mut_ptr();
    // SAFETY: the assertions above bound and align State, and all fields accept
    // every bit pattern. The native union is confined to the disjoint prefix.
    (data, unsafe {
        &mut *data.add(STREAM_DATA_BYTES).cast::<State>()
    })
}

impl State {
    fn begin(&mut self, kind: u8, alg: u8, total: usize) {
        *self = Self {
            kind,
            alg,
            remaining: total as u16,
            position: 0,
            length: 0,
        };
    }

    fn abort(&mut self, data: *mut u8) {
        // SAFETY: The state identifies the active member of the paired scratch buffer.
        unsafe { ck_stream_abort(data, self.alg, self.kind) };
        self.begin(0, 0, 0);
    }

    // Validate before narrowing the native count or advancing any cursor.
    // Other algorithms return the entire result in a single buffer.
    fn accept_chunk(&mut self, length: i32) -> Result<(), CryptoError> {
        let limit = match self.kind {
            PUBLIC if self.alg == alg::MLDSA87 => mldsa::PUBLIC87_CHUNK_BYTES,
            SIGNATURE => mldsa::STAGE_BYTES,
            _ => STREAM_DATA_BYTES,
        };
        if length <= 0 || length > i32::from(self.remaining) || length as usize > limit {
            return Err(CryptoError::Failure);
        }
        self.length = length as u16;
        self.position = 0;
        Ok(())
    }

    fn read(&mut self, data: *mut u8, out: &mut [u8]) -> Result<usize, CryptoError> {
        if (self.kind != PUBLIC && self.kind != SIGNATURE)
            || out.len() > usize::from(self.remaining)
        {
            return Err(CryptoError::Failure);
        }

        // SAFETY: Only output-producing stream states reach this point.
        let source = unsafe { ck_stream_output(data, self.alg, self.kind) };
        let mut written = 0;
        while written < out.len() {
            if self.position == self.length {
                // SAFETY: The previous chunk is exhausted and the stream still owns data.
                let length =
                    unsafe { ck_stream_refill(data, self.alg, self.kind, self.remaining.into()) };
                self.accept_chunk(length)?;
            }
            let count = usize::from(self.length - self.position).min(out.len() - written);
            // SAFETY: accept_chunk bounds the available source and count also
            // fits the disjoint output slice. No refill occurs during the copy.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    source.add(self.position.into()),
                    out.as_mut_ptr().add(written),
                    count,
                );
            }
            self.position += count as u16;
            self.remaining -= count as u16;
            written += count;
        }
        Ok(written)
    }
}

pub(super) fn operate(
    op: StreamOperation,
    alg: u8,
    scratch: &mut CryptoScratch,
    input: &[u8],
    out: &mut [u8],
) -> Result<usize, CryptoError> {
    use StreamOperation::*;
    let (data, state) = parts(scratch);
    match op {
        Abort => state.abort(data),
        Read => return state.read(data, out),
        PublicInit => {
            let total = if let Some(params) =
                mldsa::parameters(alg).filter(|_| input.len() == mldsa::SEED_BYTES)
            {
                params.public_bytes
            } else {
                #[cfg(feature = "piv")]
                {
                    mlkem::parameters(alg)
                        .filter(|_| input.len() == mlkem::SEED_BYTES)
                        .ok_or(CryptoError::Failure)?
                        .public_bytes
                }
                #[cfg(not(feature = "piv"))]
                return Err(CryptoError::Failure);
            };
            state.abort(data);
            // The provider may buffer only the first chunk; `read` refills
            // the rest. ML-DSA-87 public keys exceed the workspace.
            state.begin(PUBLIC, alg, total);
            // SAFETY: The selected variant fixes the seed size and scratch layout.
            let length = unsafe { ck_stream_public_init(alg, data, input.as_ptr()) };
            if state.accept_chunk(length).is_err() {
                state.abort(data);
                return Err(CryptoError::Failure);
            }
            return Ok(total);
        }
        SignInit | MldsaSignInit
            if input.len()
                == if alg == alg::ED448 {
                    canokey_platform_api::curve448::ED448_BYTES
                } else {
                    CLASSIC_SEED_BYTES
                } =>
        {
            let total = match alg {
                alg::ED25519 | alg::SM2 => CLASSIC_SIGNATURE_BYTES,
                alg::ED448 if cfg!(feature = "piv") => {
                    canokey_platform_api::curve448::SIGNATURE_BYTES
                }
                _ => {
                    mldsa::parameters(alg)
                        .ok_or(CryptoError::Failure)?
                        .signature_bytes
                }
            };
            let defer_context = matches!(op, MldsaSignInit);
            if defer_context && (!cfg!(feature = "piv") || mldsa::parameters(alg).is_none()) {
                return Err(CryptoError::Failure);
            }
            state.abort(data);
            state.begin(
                if defer_context {
                    MLDSA_PENDING
                } else {
                    SIGNING
                },
                alg,
                total,
            );
            // SAFETY: The validated algorithm fixes the seed length for this provider.
            if unsafe { ck_stream_sign_init(alg, data, input.as_ptr(), defer_context) } != 0 {
                state.abort(data);
                return Err(CryptoError::Failure);
            }
        }
        Sm2Identity
            if state.kind == SIGNING
                && state.alg == alg::SM2
                && input.len() <= SM2_ID_MAX_BYTES =>
        {
            // SAFETY: The active SM2 stream accepts this bounded identity.
            super::rc_unit(unsafe { ck_stream_sm2_identity(data, input.as_ptr(), input.len()) })?;
        }
        SignUpdate
            if state.kind == SIGNING || (state.kind == MLDSA_PENDING && input.len() == 1) =>
        {
            state.kind = SIGNING;
            // SAFETY: The active stream consumes the borrowed input synchronously.
            super::rc_unit(unsafe {
                ck_stream_sign_update(data, state.alg, input.as_ptr(), input.len())
            })?;
        }
        #[cfg(feature = "piv")]
        MldsaMuUpdate if matches!(state.kind, MLDSA_PENDING | MLDSA_MU) => {
            let offset = usize::from(state.position);
            if input.len() > mldsa::MU_BYTES - offset {
                return Err(CryptoError::Failure);
            }
            // SAFETY: The checked range fits in the pending message representative.
            unsafe { ck_stream_mldsa_mu_update(data, offset, input.as_ptr(), input.len()) };
            state.kind = MLDSA_MU;
            state.position += input.len() as u16;
        }
        SignFinal
            if state.kind == SIGNING
                || (state.kind == MLDSA_MU && usize::from(state.position) == mldsa::MU_BYTES) =>
        {
            let external_mu = state.kind == MLDSA_MU;
            state.kind = SIGNATURE;
            state.position = 0;
            let total = usize::from(state.remaining);
            // SAFETY: The active stream has a complete message or a full external mu.
            let n = unsafe { ck_stream_sign_final(data, state.alg, total, external_mu) };
            if state.accept_chunk(n).is_err() {
                state.abort(data);
                return Err(CryptoError::Failure);
            }
            return Ok(total);
        }
        #[cfg(feature = "piv")]
        DecapsulateInit if input.len() == mlkem::SEED_BYTES => {
            let total = mlkem::parameters(alg)
                .ok_or(CryptoError::Failure)?
                .ciphertext_bytes;
            state.abort(data);
            // SAFETY: The guard requires a full seed in the borrowed input.
            unsafe { ck_stream_decapsulate_init(data, input.as_ptr()) };
            state.begin(DECAPSULATING, alg, total);
        }
        #[cfg(feature = "piv")]
        DecapsulateUpdate
            if state.kind == DECAPSULATING && input.len() <= usize::from(state.remaining) =>
        {
            // SAFETY: The received prefix and this chunk fit the ciphertext.
            unsafe {
                ck_stream_decapsulate_update(
                    data,
                    state.position.into(),
                    input.as_ptr(),
                    input.len(),
                )
            };
            state.position += input.len() as u16;
            state.remaining -= input.len() as u16;
        }
        #[cfg(feature = "piv")]
        DecapsulateFinal
            if state.kind == DECAPSULATING
                && state.remaining == 0
                && out.len() >= mlkem::SHARED_KEY_BYTES =>
        {
            // SAFETY: The ciphertext is complete and the output holds a shared key.
            super::rc_unit(unsafe {
                ck_stream_decapsulate_final(data, state.alg, out.as_mut_ptr())
            })?;
            return Ok(mlkem::SHARED_KEY_BYTES);
        }
        _ => return Err(CryptoError::Failure),
    }
    Ok(0)
}

#[cfg(feature = "ctap")]
pub(super) fn rewind_public(scratch: &mut CryptoScratch) -> bool {
    let (_, state) = parts(scratch);
    // Only a public key buffered in one chunk can be replayed. ML-DSA-87 keys
    // exceed the workspace and stream in two chunks.
    if state.kind != PUBLIC
        || state.remaining != 0
        || !matches!(state.alg, alg::MLDSA44 | alg::MLDSA65)
    {
        return false;
    }
    state.position = 0;
    state.remaining = state.length;
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_chunks_require_progress_within_the_active_window() {
        let mut scratch = CryptoScratch::default();
        let (_, state) = parts(&mut scratch);
        state.begin(SIGNATURE, alg::MLDSA87, mldsa::DSA87.signature_bytes);
        for n in [-1, 0, mldsa::STAGE_BYTES as i32 + 1, 65537] {
            assert!(state.accept_chunk(n).is_err());
        }
        assert!(state.accept_chunk(mldsa::STAGE_BYTES as i32).is_ok());
        state.begin(PUBLIC, alg::MLDSA87, mldsa::DSA87.public_bytes);
        assert!(
            state
                .accept_chunk(mldsa::PUBLIC87_CHUNK_BYTES as i32 + 1)
                .is_err()
        );
        state.remaining = 1;
        assert!(state.accept_chunk(2).is_err());
        assert!(state.accept_chunk(1).is_ok());
    }
}
