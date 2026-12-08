// SPDX-License-Identifier: Apache-2.0
// Shared incremental digest adapter; protocol state is owned by Rust.
#include "crypto_ops.h"
#include <memzero.h>
#include <sha.h>
_Static_assert(sizeof(sha256_ctx_t) <= CK_HASH_STATE_BYTES, "Rust digest state ABI");
#ifdef USE_MBEDCRYPTO
_Static_assert(offsetof(sha256_ctx_t, op) == 0 && offsetof(sha512_ctx_t, op) == 0, "Shared PSA digest abort ABI");
#endif

int32_t ck_digest_init(void *state) {
  memzero(state, CK_HASH_STATE_BYTES);
  sha256_init(state);
  return 0;
}
int32_t ck_digest_update(void *state, const uint8_t *input, size_t n) {
  sha256_update(state, input, n);
  return 0;
}
int32_t ck_digest_final(void *state, uint8_t *out, size_t capacity) {
  if (capacity < SHA256_DIGEST_LENGTH) return -1;
  sha256_final(state, out);
  memzero(state, CK_HASH_STATE_BYTES);
  return 0;
}
int32_t ck_digest_abort(void *state) {
#ifdef USE_MBEDCRYPTO
  // Both host digest contexts have their PSA operation at offset zero.
  psa_hash_abort(state);
#endif
  memzero(state, CK_HASH_STATE_BYTES);
  return 0;
}

_Static_assert(sizeof(sha512_ctx_t) <= CK_HASH_STATE_BYTES && _Alignof(sha512_ctx_t) <= 8, "Rust SHA-384 state ABI");

#ifndef USE_MBEDCRYPTO
void ck_platform_sha384_init(sha512_ctx_t *ctx);
void ck_platform_sha384_final(sha512_ctx_t *ctx, uint8_t digest[SHA384_DIGEST_LENGTH]);
#endif

int32_t ck_sha384_init(void *state) {
  sha512_ctx_t *ctx = state;
#ifdef USE_MBEDCRYPTO
  ctx->op = psa_hash_operation_init();
  if (psa_crypto_init() != PSA_SUCCESS) return -1;
  if (psa_hash_setup(&ctx->op, PSA_ALG_SHA_384) != PSA_SUCCESS) return -1;
#else
  ck_platform_sha384_init(ctx);
#endif
  return 0;
}

int32_t ck_sha384_update(void *state, const uint8_t *input, size_t length) {
#ifdef USE_MBEDCRYPTO
  sha512_ctx_t *ctx = state;
  if (psa_hash_update(&ctx->op, input, length) != PSA_SUCCESS) return -1;
#else
  sha512_update(state, input, length);
#endif
  return 0;
}

int32_t ck_sha384_final(void *state, uint8_t *output, size_t capacity) {
  if (capacity < SHA384_DIGEST_LENGTH) return -1;
#ifdef USE_MBEDCRYPTO
  sha512_ctx_t *ctx = state;
  size_t written;
  if (psa_hash_finish(&ctx->op, output, capacity, &written) != PSA_SUCCESS || written != SHA384_DIGEST_LENGTH)
    return -1;
#else
  ck_platform_sha384_final(state, output);
#endif
  return 0;
}
