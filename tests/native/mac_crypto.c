// SPDX-License-Identifier: Apache-2.0
// Rust HMAC (crypto-backend src/mac.rs, PASS and OATH selectors) over the
// linked SHA implementation, against canokey-crypto's C HMAC and the
// RFC 2202/4231 case-1 vectors.
#include <assert.h>
#include <hmac.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int32_t ck_test_mac(uint8_t algorithm, const uint8_t *key, size_t key_len, const uint8_t *input, size_t len,
                    uint8_t out[64]);
void ck_test_hmac_sha1(const uint8_t key[20], const uint8_t *input, size_t len, uint8_t out[20]);

enum { MAC_SHA1 = 0x01, MAC_SHA256 = 0x02, MAC_SHA512 = 0x03 };

static void reference(uint8_t alg, const uint8_t *key, size_t key_len, const uint8_t *input, size_t input_len,
                      uint8_t out[64]) {
  memset(out, 0, 64);
  switch (alg) {
  case MAC_SHA1:
    hmac_sha1(key, key_len, input, input_len, out);
    break;
  case MAC_SHA256:
    hmac_sha256(key, key_len, input, input_len, out);
    break;
  case MAC_SHA512:
    hmac_sha512(key, key_len, input, input_len, out);
    break;
  default:
    abort();
  }
}

static unsigned nibble(char c) { return c <= '9' ? (unsigned)(c - '0') : (unsigned)(c - 'a' + 10); }

int main(void) {
  // Key and message lengths around the SHA-1/256 (64) and SHA-512 (128) block
  // and padding boundaries, plus keys longer than a block that are hashed first.
  const size_t lengths[] = {0, 1, 19, 20, 31, 32, 55, 56, 63, 64, 65, 111, 112, 127, 128, 129, 255, 256, 257, 1024};
  static uint8_t key[1024], input[1024];
  uint8_t actual[64], expected[64];
  for (size_t i = 0; i < sizeof(key); ++i) {
    key[i] = (uint8_t)(i * 17 + 3);
    input[i] = (uint8_t)(i * 29 + 7);
  }
  unsigned cases = 0;
  for (uint8_t alg = MAC_SHA1; alg <= MAC_SHA512; ++alg) {
    for (size_t k = 0; k < sizeof(lengths) / sizeof(lengths[0]); ++k) {
      for (size_t n = 0; n < sizeof(lengths) / sizeof(lengths[0]); ++n) {
        memset(actual, 0xa5, sizeof(actual));
        reference(alg, key, lengths[k], input, lengths[n], expected);
        assert(ck_test_mac(alg, key, lengths[k], input, lengths[n], actual) == 0);
        // Bytes after shorter digests are zeroed.
        assert(memcmp(actual, expected, sizeof(actual)) == 0);
        ++cases;
      }
    }
  }
  for (size_t n = 0; n < sizeof(lengths) / sizeof(lengths[0]); ++n) {
    hmac_sha1(key, 20, input, lengths[n], expected);
    ck_test_hmac_sha1(key, input, lengths[n], actual);
    assert(memcmp(actual, expected, SHA1_DIGEST_LENGTH) == 0);
    ++cases;
  }
  const uint8_t unsupported[] = {0x00, 0x04, 0xff};
  for (size_t i = 0; i < sizeof(unsupported); ++i) {
    memset(actual, 0xa5, sizeof(actual));
    memset(expected, 0, sizeof(expected));
    assert(ck_test_mac(unsupported[i], key, 20, input, 8, actual) == -1);
    assert(memcmp(actual, expected, sizeof(actual)) == 0);
    ++cases;
  }
  // RFC 2202 and RFC 4231 test case 1: key 0x0b repeated 20 times, "Hi There".
  const char *vectors[] = {"b617318655057264e28bc0b6fb378c8ef146be00",
                           "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
                           ("87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde"
                            "daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854")};
  memset(key, 0x0b, 20);
  for (uint8_t alg = MAC_SHA1; alg <= MAC_SHA512; ++alg) {
    assert(ck_test_mac(alg, key, 20, (const uint8_t *)"Hi There", 8, actual) == 0);
    const size_t size = strlen(vectors[alg - 1]) / 2;
    for (size_t i = 0; i < size; ++i)
      assert(actual[i] == (nibble(vectors[alg - 1][2 * i]) << 4 | nibble(vectors[alg - 1][2 * i + 1])));
    ++cases;
  }
  printf("Rust HMAC: %u cases passed\n", cases);
  return 0;
}
