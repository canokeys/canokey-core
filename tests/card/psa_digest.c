// SPDX-License-Identifier: Apache-2.0
// Host-only PSA handles and initialization macros stay with the test card.
#include <sha.h>

_Static_assert(offsetof(sha256_ctx_t, op) == 0 && offsetof(sha512_ctx_t, op) == 0, "Shared PSA abort ABI");

void ck_psa_digest_abort(void *state) { psa_hash_abort(state); }

int32_t ck_psa_sha384_init(void *state) {
  sha512_ctx_t *ctx = state;
  ctx->op = psa_hash_operation_init();
  if (psa_crypto_init() != PSA_SUCCESS) return -1;
  return psa_hash_setup(&ctx->op, PSA_ALG_SHA_384) == PSA_SUCCESS ? 0 : -1;
}

int32_t ck_psa_sha384_update(void *state, const uint8_t *input, size_t length) {
  return psa_hash_update(state, input, length) == PSA_SUCCESS ? 0 : -1;
}

int32_t ck_psa_sha384_final(void *state, uint8_t *output, size_t capacity) {
  size_t written;
  return psa_hash_finish(state, output, capacity, &written) == PSA_SUCCESS && written == SHA384_DIGEST_LENGTH ? 0 : -1;
}
