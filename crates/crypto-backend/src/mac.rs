// SPDX-License-Identifier: Apache-2.0
//! HMAC (RFC 2104) over the product's canokey-crypto SHA functions.
//!
//! SHA stays native (canokey-crypto software or a platform override); only
//! the pad orchestration is Rust, so CTAP/OATH callers can inline it. The same
//! routine behind a C callback cost CIU 208 bytes of NFCC Flash.
//!
//! Each workspace is the product's SHA context followed by one block for the
//! pad. A product states its exact context sizes in bytes and their alignment
//! (4 or 8) through the `CANOKEY_SHA{1,256,512}_CONTEXT_BYTES` and
//! `CANOKEY_SHA_CONTEXT_ALIGN` build environment, and passes the same values as
//! `CK_SHA*_CONTEXT_BYTES` and `CK_SHA_CONTEXT_ALIGN` to `c/mac_crypto.c`,
//! which checks them against `sizeof`/`_Alignof(sha*_ctx_t)`. Without them,
//! both sides reserve `HASH_STATE_BYTES` per context aligned to 8 bytes.
#[cfg(feature = "platform-mac")]
use canokey_platform_api::CryptoError;
use canokey_platform_api::HASH_STATE_BYTES;

unsafe extern "C" {
    fn memzero(ptr: *mut core::ffi::c_void, len: usize);
}

type Init = unsafe extern "C" fn(*mut u8);
type Update = unsafe extern "C" fn(*mut u8, *const u8, usize);
type Final = unsafe extern "C" fn(*mut u8, *mut u8);

struct Hash {
    context_bytes: u16,
    block_bytes: u8,
    digest_bytes: u8,
    init: Init,
    update: Update,
    finish: Final,
}

/// Decimal value from the build environment, or `default`; a malformed value
/// fails the build.
const fn build_value(value: Option<&str>, default: usize) -> usize {
    let Some(value) = value else {
        return default;
    };
    let digits = value.as_bytes();
    assert!(!digits.is_empty(), "empty SHA context parameter");
    let mut parsed = 0;
    let mut i = 0;
    while i < digits.len() {
        assert!(
            digits[i].is_ascii_digit(),
            "SHA context parameter must be decimal"
        );
        parsed = parsed * 10 + (digits[i] - b'0') as usize;
        i += 1;
    }
    parsed
}

/// Workspace word: its size is the context alignment, so an exactly sized
/// word-aligned context adds no padding to the stack frame.
const ALIGN: usize = build_value(option_env!("CANOKEY_SHA_CONTEXT_ALIGN"), 8);
const _: () = assert!(
    ALIGN == 4 || ALIGN == 8,
    "SHA context alignment must be 4 or 8"
);
struct Words<const WIDE: bool>;
trait Width {
    type Word: Copy;
    const ZERO: Self::Word;
}
impl Width for Words<true> {
    type Word = u64;
    const ZERO: u64 = 0;
}
impl Width for Words<false> {
    type Word = u32;
    const ZERO: u32 = 0;
}
type Word = <Words<{ ALIGN == 8 }> as Width>::Word;
const ZERO: Word = <Words<{ ALIGN == 8 }> as Width>::ZERO;

#[inline(never)]
fn hmac(hash: &Hash, workspace: &mut [Word], key: &[u8], input: &[u8], out: *mut u8) {
    let state = workspace.as_mut_ptr().cast::<u8>();
    // SAFETY: the wrapper allocates an aligned context followed by a whole
    // SHA block reserved for the pad, and supplies a digest-sized output.
    let pad = unsafe {
        core::slice::from_raw_parts_mut(
            state.add(usize::from(hash.context_bytes)),
            usize::from(hash.block_bytes),
        )
    };
    // SAFETY: each wrapper supplies the matching context size, full pad and
    // digest. Native updates consume their input synchronously.
    unsafe {
        if key.len() > pad.len() {
            (hash.init)(state);
            (hash.update)(state, key.as_ptr(), key.len());
            (hash.finish)(state, pad.as_mut_ptr());
        } else {
            pad[..key.len()].copy_from_slice(key);
        }
        for byte in &mut *pad {
            *byte ^= 0x36;
        }
        (hash.init)(state);
        (hash.update)(state, pad.as_ptr(), pad.len());
        (hash.update)(state, input.as_ptr(), input.len());
        (hash.finish)(state, out);
        for byte in &mut *pad {
            *byte ^= 0x36 ^ 0x5c;
        }
        (hash.init)(state);
        (hash.update)(state, pad.as_ptr(), pad.len());
        (hash.update)(state, out, usize::from(hash.digest_bytes));
        (hash.finish)(state, out);
        memzero(state.cast(), core::mem::size_of_val(workspace));
    }
}

macro_rules! hmac {
    ($name:ident, $init:ident, $update:ident, $final:ident,
     $context:literal, $block:expr, $digest:expr) => {
        unsafe extern "C" {
            fn $init(ctx: *mut u8);
            fn $update(ctx: *mut u8, data: *const u8, len: usize);
            fn $final(ctx: *mut u8, out: *mut u8);
        }

        pub(crate) fn $name(key: &[u8], input: &[u8], out: &mut [u8; $digest]) {
            const CONTEXT: usize = build_value(option_env!($context), HASH_STATE_BYTES);
            const _: () = assert!(CONTEXT <= u16::MAX as usize);
            const HASH: Hash = Hash {
                context_bytes: CONTEXT as u16,
                block_bytes: $block,
                digest_bytes: $digest,
                init: $init,
                update: $update,
                finish: $final,
            };
            // Zeroed: PSA host contexts must start inactive.
            let mut workspace = [ZERO; (CONTEXT + $block).div_ceil(ALIGN)];
            hmac(&HASH, &mut workspace, key, input, out.as_mut_ptr());
        }
    };
}
#[cfg(any(feature = "platform-hmac", feature = "oath"))]
hmac!(
    sha1,
    sha1_init,
    sha1_update,
    sha1_final,
    "CANOKEY_SHA1_CONTEXT_BYTES",
    64,
    20
);
#[cfg(feature = "platform-mac")]
hmac!(
    sha256,
    sha256_init,
    sha256_update,
    sha256_final,
    "CANOKEY_SHA256_CONTEXT_BYTES",
    64,
    32
);
#[cfg(any(feature = "ctap", feature = "oath"))]
hmac!(
    sha512,
    sha512_init,
    sha512_update,
    sha512_final,
    "CANOKEY_SHA512_CONTEXT_BYTES",
    128,
    64
);

/// See [`canokey_platform_api::Crypto::mac`]. SHA-256 serves every profile
/// with a MAC. CTAP and OATH select SHA-512, and OATH selects SHA-1.
#[cfg(feature = "platform-mac")]
pub(crate) fn mac(
    algorithm: u8,
    key: &[u8],
    input: &[u8],
    out: &mut [u8; 64],
) -> Result<(), CryptoError> {
    // Native MAC selectors: 0x01/0x02/0x03 = HMAC-SHA-1/256/512.
    #[cfg(feature = "oath")]
    const SHA1: u8 = 0x01;
    const SHA256: u8 = 0x02;
    #[cfg(any(feature = "ctap", feature = "oath"))]
    const SHA512: u8 = 0x03;
    out.fill(0);
    match algorithm {
        #[cfg(feature = "oath")]
        SHA1 => sha1(key, input, out.first_chunk_mut().unwrap()),
        SHA256 => sha256(key, input, out.first_chunk_mut().unwrap()),
        #[cfg(any(feature = "ctap", feature = "oath"))]
        SHA512 => sha512(key, input, out),
        _ => return Err(CryptoError::Failure),
    }
    Ok(())
}
