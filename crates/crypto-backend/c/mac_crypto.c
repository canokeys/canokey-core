// SPDX-License-Identifier: Apache-2.0
// Check both the generic HMAC pad reservation and the product digest ABI.
#include "platform_abi.h"
#include <rust_crypto.h>
_Static_assert(CK_HASH_STATE_BYTES == CK_RUST_HASH_STATE_BYTES, "Shared SHA context reservation");
