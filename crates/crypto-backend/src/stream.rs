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

// C receives a thin pointer to the fixed-size prefix, never the cursor.
type NativeData = [u8; STREAM_DATA_BYTES];

// Borrow the native union and its Rust cursor together. No second
// workspace is allocated, and the cursor cannot outlive its backing bytes.
#[repr(C, align(8))]
struct Stream {
    data: NativeData,
    kind: u8,
    alg: u8,
    remaining: u16,
    position: u16,
    length: u16,
}

const _: () = {
    assert!(core::mem::align_of::<CryptoScratch>() == STREAM_DATA_ALIGN);
    assert!(core::mem::align_of::<Stream>() == STREAM_DATA_ALIGN);
    assert!(core::mem::offset_of!(Stream, kind) == STREAM_DATA_BYTES);
    assert!(core::mem::size_of::<Stream>() <= CRYPTO_SCRATCH_BYTES);
};

unsafe extern "C" {
    fn ck_stream_abort(data: *mut NativeData, alg: u8, kind: u8);
    fn ck_stream_output(data: *const NativeData, alg: u8, kind: u8) -> *const u8;
    fn ck_stream_refill(data: *mut NativeData, alg: u8, kind: u8, remaining: usize) -> i32;
    fn ck_stream_public_init(alg: u8, data: *mut NativeData, seed: *const u8) -> i32;
    fn ck_stream_sign_init(
        alg: u8,
        data: *mut NativeData,
        seed: *const u8,
        defer_context: bool,
    ) -> i32;
    fn ck_stream_sm2_identity(data: *mut NativeData, input: *const u8, n: usize) -> i32;
    fn ck_stream_sign_update(data: *mut NativeData, alg: u8, input: *const u8, n: usize) -> i32;
    #[cfg(feature = "piv")]
    fn ck_stream_mldsa_mu_update(data: *mut NativeData, offset: usize, input: *const u8, n: usize);
    fn ck_stream_sign_final(data: *mut NativeData, alg: u8, total: usize, external_mu: bool)
    -> i32;
    #[cfg(feature = "piv")]
    fn ck_stream_decapsulate_init(data: *mut NativeData, seed: *const u8);
    #[cfg(feature = "piv")]
    fn ck_stream_decapsulate_update(
        data: *mut NativeData,
        offset: usize,
        input: *const u8,
        n: usize,
    );
    #[cfg(feature = "piv")]
    fn ck_stream_decapsulate_final(data: *mut NativeData, alg: u8, out: *mut u8) -> i32;
}

impl Stream {
    fn borrow(scratch: &mut CryptoScratch) -> &mut Self {
        // SAFETY: The assertions above check the size, alignment and native
        // prefix boundary. All fields accept any initialized bit pattern.
        unsafe { &mut *scratch.as_mut_ptr().cast::<Self>() }
    }

    fn begin(&mut self, kind: u8, alg: u8, total: usize) {
        self.kind = kind;
        self.alg = alg;
        self.remaining = total as u16;
        self.position = 0;
        self.length = 0;
    }

    fn abort(&mut self) {
        // SAFETY: The cursor identifies the active member of this native union.
        unsafe { ck_stream_abort(&mut self.data, self.alg, self.kind) };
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

    fn read(&mut self, out: &mut [u8]) -> Result<usize, CryptoError> {
        if !matches!(self.kind, PUBLIC | SIGNATURE) || out.len() > usize::from(self.remaining) {
            return Err(CryptoError::Failure);
        }

        let total = out.len();
        let mut rest = out;
        while !rest.is_empty() {
            if self.position == self.length {
                // SAFETY: The previous chunk is exhausted and the stream still owns data.
                let length = unsafe {
                    ck_stream_refill(&mut self.data, self.alg, self.kind, self.remaining.into())
                };
                self.accept_chunk(length)?;
            }
            // SAFETY: The provider exposes the initialized bytes counted by
            // accept_chunk. The slice expires before any further refill.
            let chunk = unsafe {
                let source = ck_stream_output(&self.data, self.alg, self.kind);
                if source.is_null() {
                    return Err(CryptoError::Failure);
                }
                core::slice::from_raw_parts(source, self.length.into())
            };
            let chunk = &chunk[usize::from(self.position)..];
            let count = chunk.len().min(rest.len());
            let (dst, tail) = rest.split_at_mut(count);
            dst.copy_from_slice(&chunk[..count]);
            rest = tail;
            self.position += count as u16;
            self.remaining -= count as u16;
        }
        Ok(total)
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
    let state = Stream::borrow(scratch);
    match op {
        Abort => state.abort(),
        Read => return state.read(out),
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
            state.abort();
            // The provider may buffer only the first chunk; `read` refills
            // the rest. ML-DSA-87 public keys exceed the workspace.
            state.begin(PUBLIC, alg, total);
            // SAFETY: The selected variant fixes the seed size and scratch layout.
            let length = unsafe { ck_stream_public_init(alg, &mut state.data, input.as_ptr()) };
            if state.accept_chunk(length).is_err() {
                state.abort();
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
            state.abort();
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
            if unsafe { ck_stream_sign_init(alg, &mut state.data, input.as_ptr(), defer_context) }
                != 0
            {
                state.abort();
                return Err(CryptoError::Failure);
            }
        }
        Sm2Identity
            if state.kind == SIGNING
                && state.alg == alg::SM2
                && input.len() <= SM2_ID_MAX_BYTES =>
        {
            // SAFETY: The active SM2 stream accepts this bounded identity.
            super::rc_unit(unsafe {
                ck_stream_sm2_identity(&mut state.data, input.as_ptr(), input.len())
            })?;
        }
        SignUpdate
            if state.kind == SIGNING || (state.kind == MLDSA_PENDING && input.len() == 1) =>
        {
            state.kind = SIGNING;
            // SAFETY: The active stream consumes the borrowed input synchronously.
            super::rc_unit(unsafe {
                ck_stream_sign_update(&mut state.data, state.alg, input.as_ptr(), input.len())
            })?;
        }
        #[cfg(feature = "piv")]
        MldsaMuUpdate if matches!(state.kind, MLDSA_PENDING | MLDSA_MU) => {
            let offset = usize::from(state.position);
            if input.len() > mldsa::MU_BYTES - offset {
                return Err(CryptoError::Failure);
            }
            // SAFETY: The checked range fits in the pending message representative.
            unsafe {
                ck_stream_mldsa_mu_update(&mut state.data, offset, input.as_ptr(), input.len())
            };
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
            let n = unsafe { ck_stream_sign_final(&mut state.data, state.alg, total, external_mu) };
            if state.accept_chunk(n).is_err() {
                state.abort();
                return Err(CryptoError::Failure);
            }
            return Ok(total);
        }
        #[cfg(feature = "piv")]
        DecapsulateInit if input.len() == mlkem::SEED_BYTES => {
            let total = mlkem::parameters(alg)
                .ok_or(CryptoError::Failure)?
                .ciphertext_bytes;
            state.abort();
            // SAFETY: The guard requires a full seed in the borrowed input.
            unsafe { ck_stream_decapsulate_init(&mut state.data, input.as_ptr()) };
            state.begin(DECAPSULATING, alg, total);
        }
        #[cfg(feature = "piv")]
        DecapsulateUpdate
            if state.kind == DECAPSULATING && input.len() <= usize::from(state.remaining) =>
        {
            // SAFETY: The received prefix and this chunk fit the ciphertext.
            unsafe {
                ck_stream_decapsulate_update(
                    &mut state.data,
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
                ck_stream_decapsulate_final(&mut state.data, state.alg, out.as_mut_ptr())
            })?;
            return Ok(mlkem::SHARED_KEY_BYTES);
        }
        _ => return Err(CryptoError::Failure),
    }
    Ok(0)
}

#[cfg(feature = "ctap")]
pub(super) fn rewind_public(scratch: &mut CryptoScratch) -> bool {
    let state = Stream::borrow(scratch);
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
    fn cursor_updates_preserve_native_data_and_scratch_reuse_resets_the_cursor() {
        let mut scratch = CryptoScratch::new();
        scratch.bytes_mut().fill(0x5a);
        let state = Stream::borrow(&mut scratch);
        state.begin(PUBLIC, alg::MLDSA44, 2);
        state.accept_chunk(2).unwrap();
        state.position = 1;
        state.remaining = 1;

        assert!(scratch.bytes_mut().iter().all(|&byte| byte == 0x5a));
        let state = Stream::borrow(&mut scratch);
        assert_eq!((state.kind, state.alg), (0, 0));
        assert_eq!((state.position, state.length, state.remaining), (0, 0, 0));
    }

    #[test]
    fn native_chunks_require_progress_within_the_active_window() {
        let mut scratch = CryptoScratch::default();
        let state = Stream::borrow(&mut scratch);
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
