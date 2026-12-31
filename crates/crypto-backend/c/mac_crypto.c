// SPDX-License-Identifier: Apache-2.0
// Check both the generic HMAC pad reservation and the product digest ABI.
#include "platform_abi.h"
#include <rust_crypto.h>
_Static_assert(CK_HASH_STATE_BYTES == CK_RUST_HASH_STATE_BYTES, "Shared SHA context reservation");
_Static_assert(sizeof(sha256_ctx_t) <= CK_HASH_STATE_BYTES && sizeof(sha512_ctx_t) <= CK_HASH_STATE_BYTES,
               "Rust incremental digest reservation");
_Static_assert(_Alignof(sha256_ctx_t) <= 8 && _Alignof(sha512_ctx_t) <= 8, "Rust HashState alignment");
_Static_assert(SHA384_DIGEST_LENGTH == 48, "Rust SHA-384 output width");
