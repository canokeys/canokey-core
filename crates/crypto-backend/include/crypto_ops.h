// SPDX-License-Identifier: Apache-2.0
// Core-owned native crypto interfaces, including the Rust digest exports.
// Product-supplied callbacks are in platform_callbacks.h.
#ifndef CK_NATIVE_CRYPTO_OPS_H
#define CK_NATIVE_CRYPTO_OPS_H
#include <stddef.h>
#include <stdint.h>
#include "platform_abi.h"
#include <ecc.h>
#include <rsa.h>
#include <stdbool.h>

// The CTAP-only adapter must not keep X25519 through the generic, out-of-line
// ECC public-key dispatcher. Keep the same primitive and validation semantics.
static inline int ck_ecc_complete_key(key_type_t alg, ecc_key_t *key) {
#if defined(CANOKEY_APPLET_CTAP) && !defined(CANOKEY_APPLET_OPENPGP) && !defined(CANOKEY_APPLET_PIV)
  if (IS_SHORT_WEIERSTRASS(alg)) return K__short_weierstrass_complete_key(alg, key);
  if (alg == ED448) return ecc_complete_key(ED448, key);
  if (alg != ED25519) return -1;
  K__ed25519_publickey(key->pri, key->pub);
  return 0;
#else
  return ecc_complete_key(alg, key);
#endif
}

/* Buffers are borrowed for the call. Material/scratch use the native workspace
 * layout checked by the adapters; persisted keys are encoded by Rust. */
/* The caller selects a supported ECC algorithm and supplies sufficient output. */
int32_t ck_key_ec_generate(uint8_t alg, rsa_key_t *material, uint8_t *public_out);
int32_t ck_key_ec_validate(uint8_t alg, rsa_key_t *material);
int32_t ck_key_ec_sign(uint8_t alg, rsa_key_t *material, const uint8_t *input, size_t length, uint8_t *output,
                       size_t capacity);
int32_t ck_key_ec_agree(uint8_t alg, rsa_key_t *material, const uint8_t *input, size_t length, uint8_t *output);
int32_t ck_sm2_message_digest(ecc_key_t *key, const uint8_t *input, size_t length, uint8_t *output);
int32_t ck_crypto_aes192(const uint8_t *key, const uint8_t *input, uint8_t *output);
/* The caller owns the lifecycle and validates all lengths and offsets.
 * Stream kinds match the private state values in crypto-backend/src/stream.rs. */
enum ck_stream_kind {
  CK_STREAM_KIND_PUBLIC = 0x01,
  CK_STREAM_KIND_SIGNING = 0x02,
  CK_STREAM_KIND_SIGNATURE = 0x03,
  CK_STREAM_KIND_DECAPSULATING = 0x04,
};
void ck_stream_abort(void *scratch, uint8_t alg, uint8_t kind);
/* Expose the entire initialized output window until the next refill or
 * abort. Its address may change on refill. Return NULL on failure. */
const uint8_t *ck_stream_output(const void *scratch, uint8_t alg, uint8_t kind);
/* Return -1 on failure, otherwise a positive initialized length bounded by
 * remaining and the selected output window. Zero never signals completion. */
int32_t ck_stream_refill(void *scratch, uint8_t alg, uint8_t kind, size_t remaining);
/* Return the length of the first public-key chunk, or -1. */
int32_t ck_stream_public_init(uint8_t alg, void *scratch, const uint8_t *input);
int32_t ck_stream_sign_init(uint8_t alg, void *scratch, const uint8_t *input, bool defer_context);
int32_t ck_stream_sm2_identity(void *scratch, const uint8_t *input, size_t n);
int32_t ck_stream_sign_update(void *scratch, uint8_t alg, const uint8_t *input, size_t n);
void ck_stream_mldsa_mu_update(void *scratch, size_t offset, const uint8_t *input, size_t n);
int32_t ck_stream_sign_final(void *scratch, uint8_t alg, size_t total, bool external_mu);
void ck_stream_decapsulate_init(void *scratch, const uint8_t *input);
void ck_stream_decapsulate_update(void *scratch, size_t offset, const uint8_t *input, size_t n);
/* Final writes the 32-byte shared key on success and clears it on error.
 * The caller must abort the stream on either outcome to clear scratch. */
int32_t ck_stream_decapsulate_final(void *scratch, uint8_t alg, uint8_t *out);
/* Incremental SHA-256 and SHA-384. State is an aligned CK_HASH_STATE_BYTES reservation.
 * Return zero on success. Final requires capacity for the selected digest.
 * Abort erases the reservation and releases any active PSA hash operation. */
int32_t ck_digest_init(void *state);
int32_t ck_digest_update(void *state, const uint8_t *input, size_t length);
int32_t ck_digest_final(void *state, uint8_t *output, size_t capacity);
int32_t ck_digest_abort(void *state);
int32_t ck_sha384_init(void *state);
int32_t ck_sha384_update(void *state, const uint8_t *input, size_t length);
int32_t ck_sha384_final(void *state, uint8_t *output, size_t capacity);
/* Backend-selected digest bridge called by digest.rs (implemented in key_crypto.c). */
int32_t ck_crypto_digest_abort(void *state);
int32_t ck_crypto_sha384_init(void *state);
int32_t ck_crypto_sha384_update(void *state, const uint8_t *input, size_t length);
int32_t ck_crypto_sha384_final(void *state, uint8_t *output, size_t capacity);
/* Internal primitive adapter shared by key_crypto.c and piv_crypto.c. */
int32_t ck_sm2_exchange(ecc_key_t *key, const uint8_t *input, size_t length, uint8_t *output);
int32_t ck_crypto_p384_sign(const uint8_t scalar[48], const uint8_t digest[48], uint8_t out[96]);
#endif
