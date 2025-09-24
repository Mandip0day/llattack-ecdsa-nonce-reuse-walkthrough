#!/usr/bin/env python3
# Minimal demo: reuse the same nonce k with the SAME key across two messages and recover the private key.

import hashlib
from ecdsa import SigningKey, SECP256k1
from ecdsa.numbertheory import inverse_mod

sha256_int = lambda m, n: int.from_bytes(hashlib.sha256(m).digest(), "big") % n

curve = SECP256k1
G = curve.generator
n = G.order()

sk = SigningKey.generate(curve=SECP256k1)
priv = sk.privkey.secret_multiplier

k = 0x1A2B3C4D5E6F
R = k * G
r = R.x() % n
k_inv = inverse_mod(k, n)

m1, m2 = b"one", b"two"
z1, z2 = sha256_int(m1, n), sha256_int(m2, n)

s1 = (k_inv * (z1 + (r * priv) % n)) % n
s2 = (k_inv * (z2 + (r * priv) % n)) % n

s_diff = (s1 - s2) % n
z_diff = (z1 - z2) % n
inv_sdiff = inverse_mod(s_diff, n)
k_rec = (z_diff * inv_sdiff) % n

from_k = (s1 * k_rec - z1) % n
inv_r = inverse_mod(r, n)
priv_rec = (from_k * inv_r) % n

print("priv == priv_rec?", priv == priv_rec)
