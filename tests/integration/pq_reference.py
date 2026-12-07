# SPDX-License-Identifier: Apache-2.0
"""Independent helpers for PQC wire tests.

The ML-KEM-512 adapter exposes the raw-key operations used by the tests.
kyber-py provides FIPS 203 arithmetic, seed derivation and implicit rejection.
"""
from hashlib import shake_256

from kyber_py.ml_kem import ML_KEM_512


def mldsa_mu(public, message, context):
    """Compute the FIPS 204 message representative for pure ML-DSA."""
    tr = shake_256(public.public_bytes_raw()).digest(64)
    return shake_256(tr + bytes((0x00, len(context))) + context + message).digest(64)


class MLKEM512PublicKey:
    def __init__(self, raw):
        if len(raw) != 800:
            raise ValueError("ML-KEM-512 public key must contain 800 bytes")
        self.raw = raw

    @classmethod
    def from_public_bytes(cls, raw):
        return cls(bytes(raw))

    def public_bytes_raw(self):
        return self.raw

    def encapsulate(self):
        return ML_KEM_512.encaps(self.raw)


class MLKEM512PrivateKey:
    def __init__(self, public, secret):
        self.public = public
        self.secret = secret

    @classmethod
    def from_seed_bytes(cls, seed):
        if len(seed) != 64:
            raise ValueError("ML-KEM seed must contain 64 bytes")
        public, secret = ML_KEM_512._keygen_internal(seed[:32], seed[32:])
        return cls(public, secret)

    def public_key(self):
        return MLKEM512PublicKey(self.public)

    def decapsulate(self, ciphertext):
        return ML_KEM_512.decaps(self.secret, ciphertext)
