// SPDX-License-Identifier: Apache-2.0
// Primitive adapter. KeyMaterial is a borrowed native ABI view in the shared
// Rust session workspace, never a persisted native C struct.
#include "crypto_ops.h"
#include "platform_callbacks.h"
#include <ecc.h>
#include <rsa.h>
#include <sha.h>
#include <sm3.h>
#include <memzero.h>
#include <stddef.h>
#include <string.h>

_Static_assert(ED448 == CK_ALG_ED448 && X448 == CK_ALG_X448 && MLDSA87 == CK_ALG_MLDSA87 &&
                   MLKEM1024 == CK_ALG_MLKEM1024,
               "Rust algorithm IDs follow key_type_t");
_Static_assert(sizeof(ecc_key_t) == MAX_EC_PRIVATE_KEY + MAX_EC_PUBLIC_KEY &&
                   offsetof(ecc_key_t, pub) == MAX_EC_PRIVATE_KEY,
               "ECC workspace ABI");
_Static_assert(sizeof(rsa_key_t) == CK_KEY_METADATA_BYTES + CK_KEY_BYTES &&
                   offsetof(rsa_key_t, e) == CK_KEY_METADATA_BYTES &&
                   offsetof(rsa_key_t, p) == CK_KEY_METADATA_BYTES + CK_RSA_EXPONENT_BYTES &&
                   offsetof(rsa_key_t, q) == offsetof(rsa_key_t, p) + CK_RSA_LIMB_BYTES &&
                   offsetof(rsa_key_t, dp) == offsetof(rsa_key_t, q) + CK_RSA_LIMB_BYTES &&
                   offsetof(rsa_key_t, dq) == offsetof(rsa_key_t, dp) + CK_RSA_LIMB_BYTES &&
                   offsetof(rsa_key_t, qinv) == offsetof(rsa_key_t, dq) + CK_RSA_LIMB_BYTES,
               "Rust KeyMaterial ABI");
#if defined(CANOKEY_APPLET_CTAP) || defined(CANOKEY_APPLET_PIV)
// Keep the SM3 context out of the ordinary ECC signing call's stack frame.
__attribute__((noinline)) int32_t ck_sm2_message_digest(ecc_key_t *key, const uint8_t *input, size_t length,
                                                        uint8_t *out) {
  if (ck_ecc_complete_key(SM2, key) < 0 || sm2_z(SM2_ID_DEFAULT, key, out) < 0) return -1;
  sm3_ctx_t hash;
  sm3_init(&hash);
  sm3_update(&hash, out, SM3_DIGEST_LENGTH);
  sm3_update(&hash, input, length);
  sm3_final(&hash, out);
  memzero(&hash, sizeof(hash));
  return SM3_DIGEST_LENGTH;
}

#endif

#ifdef USE_MBEDCRYPTO
_Static_assert(offsetof(sha256_ctx_t, op) == 0 && offsetof(sha512_ctx_t, op) == 0,
               "Shared PSA digest operation offset");

int32_t ck_crypto_digest_abort(void *state) {
  (void)psa_hash_abort((psa_hash_operation_t *)state);
  memzero(state, CK_HASH_STATE_BYTES);
  return 0;
}

int32_t ck_crypto_sha384_init(void *state) {
  sha512_ctx_t *ctx = state;
  memzero(state, CK_HASH_STATE_BYTES);
  ctx->op = psa_hash_operation_init();
  if (psa_crypto_init() != PSA_SUCCESS || psa_hash_setup(&ctx->op, PSA_ALG_SHA_384) != PSA_SUCCESS) {
    (void)psa_hash_abort(&ctx->op);
    memzero(state, CK_HASH_STATE_BYTES);
    return -1;
  }
  return 0;
}

int32_t ck_crypto_sha384_update(void *state, const uint8_t *input, size_t length) {
  sha512_ctx_t *ctx = state;
  if (psa_hash_update(&ctx->op, input, length) != PSA_SUCCESS) {
    (void)psa_hash_abort(&ctx->op);
    memzero(state, CK_HASH_STATE_BYTES);
    return -1;
  }
  return 0;
}

int32_t ck_crypto_sha384_final(void *state, uint8_t *output, size_t capacity) {
  sha512_ctx_t *ctx = state;
  size_t written = 0;
  if (capacity < SHA384_DIGEST_LENGTH) return -1;
  psa_status_t status = psa_hash_finish(&ctx->op, output, SHA384_DIGEST_LENGTH, &written);
  memzero(state, CK_HASH_STATE_BYTES);
  return status == PSA_SUCCESS && written == SHA384_DIGEST_LENGTH ? 0 : -1;
}
#else
void ck_platform_sha384_init(sha512_ctx_t *ctx);
void ck_platform_sha384_final(sha512_ctx_t *ctx, uint8_t digest[SHA384_DIGEST_LENGTH]);

int32_t ck_crypto_digest_abort(void *state) {
  memzero(state, CK_HASH_STATE_BYTES);
  return 0;
}

int32_t ck_crypto_sha384_init(void *state) {
  memzero(state, CK_HASH_STATE_BYTES);
  ck_platform_sha384_init(state);
  return 0;
}

int32_t ck_crypto_sha384_update(void *state, const uint8_t *input, size_t length) {
  sha512_update(state, input, length);
  return 0;
}

int32_t ck_crypto_sha384_final(void *state, uint8_t *output, size_t capacity) {
  if (capacity < SHA384_DIGEST_LENGTH) return -1;
  ck_platform_sha384_final(state, output);
  memzero(state, CK_HASH_STATE_BYTES);
  return 0;
}
#endif

// Native ECC borrows the aligned payload of the shared RSA-capacity workspace.
static ecc_key_t *ecc_view(rsa_key_t *material) {
  return (ecc_key_t *)(void *)((uint8_t *)material + CK_KEY_METADATA_BYTES);
}

int32_t ck_key_ec_generate(uint8_t alg, rsa_key_t *material, uint8_t *public_out) {
  return ecc_generate_bytes(alg, ecc_view(material), public_out);
}

int32_t ck_key_ec_validate(uint8_t alg, rsa_key_t *material) {
  ecc_key_t *key = ecc_view(material);
  return ecc_verify_private_key(alg, key) ? ck_ecc_complete_key(alg, key) : -1;
}

int32_t ck_key_ec_sign(uint8_t alg, rsa_key_t *material, const uint8_t *input, size_t n, uint8_t *out,
                       size_t capacity) {
  return ecc_sign_bytes(alg, ecc_view(material), CK_KEY_BYTES, input, n, out, capacity);
}

#ifdef CANOKEY_APPLET_CTAP
#ifndef USE_MBEDCRYPTO
void ck_platform_sha384(const uint8_t *input, size_t n, uint8_t out[SHA384_DIGEST_LENGTH]);
#endif

int32_t ck_key_es384_sign(rsa_key_t *material, const uint8_t *input, size_t n, uint8_t *out, size_t capacity) {
  uint8_t digest[SHA384_DIGEST_LENGTH];
#ifdef USE_MBEDCRYPTO
  size_t written;
  if (psa_crypto_init() != PSA_SUCCESS ||
      psa_hash_compute(PSA_ALG_SHA_384, input, n, digest, sizeof(digest), &written) != PSA_SUCCESS ||
      written != sizeof(digest)) {
    memzero(digest, sizeof(digest));
    return -1;
  }
#else
  ck_platform_sha384(input, n, digest);
#endif
  int32_t result = ck_key_ec_sign(SECP384R1, material, digest, sizeof(digest), out, capacity);
  memzero(digest, sizeof(digest));
  return result;
}
#endif

int32_t ck_key_ec_agree(uint8_t alg, rsa_key_t *material, const uint8_t *input, size_t n, uint8_t *out) {
  return ecc_agree_bytes(alg, ecc_view(material), input, n, out, MAX_EC_PUBLIC_KEY);
}

#include <aes.h>
int32_t ck_crypto_aes192(const uint8_t *key, const uint8_t *input, uint8_t *out) { return aes192_enc(input, out, key); }

// Fixed-size P-384 signing avoids reserving the RSA workspace while a streamed
// CTAP response retains its small framing bytes in the shared session scratch.
int32_t ck_crypto_p384_sign(const uint8_t scalar[SHA384_DIGEST_LENGTH], const uint8_t digest[SHA384_DIGEST_LENGTH],
                            uint8_t out[2 * SHA384_DIGEST_LENGTH]) {
  ecc_key_t key = {0};
  memcpy(key.pri, scalar, SHA384_DIGEST_LENGTH);
  int r = ecc_sign(SECP384R1, &key, digest, SHA384_DIGEST_LENGTH, out);
  memzero(&key, sizeof(key));
  return r < 0 ? -1 : 0;
}
