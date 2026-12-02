// SPDX-License-Identifier: Apache-2.0
// Compile-time ABI check for the Rust HMAC in src/mac.rs, which reserves each
// SHA context on the stack. A product that passes CANOKEY_SHA*_CONTEXT_BYTES and
// CANOKEY_SHA_CONTEXT_ALIGN to Cargo passes the same values here as
// CK_SHA*_CONTEXT_BYTES and CK_SHA_CONTEXT_ALIGN; sizes must equal
// sizeof(sha*_ctx_t). Otherwise both sides reserve CK_HASH_STATE_BYTES per
// context with 8-byte alignment.
#include "platform_abi.h"
#include <sha.h>

#ifndef CK_SHA_CONTEXT_ALIGN
#define CK_SHA_CONTEXT_ALIGN 8
#endif
_Static_assert(CK_SHA_CONTEXT_ALIGN == 4 || CK_SHA_CONTEXT_ALIGN == 8, "Rust HMAC aligns to 4 or 8 bytes");

#define CK_CHECK_SHA(type, bytes, exact)                                                                               \
  _Static_assert((exact) ? sizeof(type) == (bytes) : sizeof(type) <= (bytes), #type " size differs from Rust HMAC");   \
  _Static_assert(_Alignof(type) <= CK_SHA_CONTEXT_ALIGN, #type " needs more alignment than Rust HMAC provides")

#ifdef CK_SHA1_CONTEXT_BYTES
CK_CHECK_SHA(sha1_ctx_t, CK_SHA1_CONTEXT_BYTES, 1);
#else
CK_CHECK_SHA(sha1_ctx_t, CK_HASH_STATE_BYTES, 0);
#endif
#ifdef CK_SHA256_CONTEXT_BYTES
CK_CHECK_SHA(sha256_ctx_t, CK_SHA256_CONTEXT_BYTES, 1);
#else
CK_CHECK_SHA(sha256_ctx_t, CK_HASH_STATE_BYTES, 0);
#endif
#ifdef CK_SHA512_CONTEXT_BYTES
CK_CHECK_SHA(sha512_ctx_t, CK_SHA512_CONTEXT_BYTES, 1);
#else
CK_CHECK_SHA(sha512_ctx_t, CK_HASH_STATE_BYTES, 0);
#endif
