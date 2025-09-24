#!/usr/bin/env python3
# LL (Latin) Attack / ECDSA Nonce Reuse Walkthrough
# - 'False pattern' demo first: two DIFFERENT private keys reuse the same k -> naive recovery fails.
# - Real nonce-reuse: SAME private key, SAME k across two messages -> recover k and then the private key.
# Prints ONE BY ONE with delays or manual pauses. Safe test-only keys. Do NOT use on real keys.

import argparse
import hashlib
import sys
import time
from ecdsa import SigningKey, SECP256k1
from ecdsa.numbertheory import inverse_mod

def bigint_fmt(x: int) -> str:
    s = str(int(x))
    parts = []
    while s:
        parts.append(s[-3:])
        s = s[:-3]
    return "_".join(reversed(parts))

def say(line="", delay=0.9, manual=False, indent=0):
    print((" " * indent) + line)
    sys.stdout.flush()
    if manual:
        input()
    else:
        time.sleep(delay)

def block(title, delay, manual):
    bar = "=" * len(title)
    say("", delay, manual)
    say(bar, delay, manual)
    say(title, delay, manual)
    say(bar, delay, manual)

def dots(msg, n=3, delay_each=0.35, manual=False, indent=0):
    print((" " * indent) + msg, end="", flush=True)
    if manual:
        input(" (press Enter)")
        print()
        return
    for _ in range(n):
        time.sleep(delay_each)
        print(".", end="", flush=True)
    print()

def zhash(m: bytes, n: int) -> int:
    return int.from_bytes(hashlib.sha256(m).digest(), "big") % n

def demo_false_pattern(delay, manual):
    curve = SECP256k1
    G = curve.generator
    n = G.order()

    block("PART A — 'False pattern' myth-check (two different keys, same k)", delay, manual)
    say("Setup:", delay, manual)
    say(f"Curve: SECP256k1, order n = {bigint_fmt(n)}", delay, manual, indent=2)

    sk1 = SigningKey.generate(curve=SECP256k1)
    sk2 = SigningKey.generate(curve=SECP256k1)
    priv1 = sk1.privkey.secret_multiplier
    priv2 = sk2.privkey.secret_multiplier

    bad_k = 0x1A2B3C4D5E6F
    dots(f"Choosing SAME nonce k for two signers (bad_k = {hex(bad_k)})", manual=manual, indent=2)

    R = bad_k * G
    r = R.x() % n

    say("ECDSA signing equations:", delay, manual, indent=2)
    say("s = k^{-1} * (z + r * priv) (mod n)", delay, manual, indent=4)

    m1 = b"victim message (signer 1)"
    m2 = b"victim message (signer 2)"
    z1 = zhash(m1, n)
    z2 = zhash(m2, n)
    k_inv = inverse_mod(bad_k, n)

    s1 = (k_inv * (z1 + (r * priv1) % n)) % n
    s2 = (k_inv * (z2 + (r * priv2) % n)) % n

    say("We observe two signatures with the same r but from different keys:", delay, manual, indent=2)
    say(f"r = {bigint_fmt(r)}", delay, manual, indent=4)
    say(f"s1 = {bigint_fmt(s1)}   (signer1)", delay, manual, indent=4)
    say(f"s2 = {bigint_fmt(s2)}   (signer2)", delay, manual, indent=4)

    block("Attempt the naive recovery (WRONG HERE):", delay, manual)
    say("Naive formula (works only if SAME private key):", delay, manual, indent=2)
    say("k = (z1 - z2) * (s1 - s2)^{-1}  (mod n)", delay, manual, indent=4)

    s_diff = (s1 - s2) % n
    z_diff = (z1 - z2) % n
    inv_sdiff = inverse_mod(s_diff, n)
    k_naive = (z_diff * inv_sdiff) % n

    say(f"Computed k_naive = {bigint_fmt(k_naive)}", delay, manual, indent=2)
    say(f"Actual bad_k    = {bigint_fmt(bad_k % n)}", delay, manual, indent=2)
    say(f"Match? -> {k_naive == (bad_k % n)}", delay, manual, indent=2)

    block("Why it fails:", delay, manual)
    say("Because with DIFFERENT private keys:", delay, manual, indent=2)
    say("s1 - s2 = k^{-1} * (z1 - z2 + r*(priv1 - priv2)) (mod n)", delay, manual, indent=4)
    say("That extra r*(priv1 - priv2) term ruins the simple inversion trick.", delay, manual, indent=4)
    say("Conclusion: with two different private keys, you cannot solve k (or the keys) from only these two signatures.", delay, manual, indent=2)

def demo_real_reuse(delay, manual):
    curve = SECP256k1
    G = curve.generator
    n = G.order()

    block("PART B — Real LL attack: SAME key, SAME nonce k", delay, manual)
    say("Setup:", delay, manual)
    say(f"Curve: SECP256k1, order n = {bigint_fmt(n)}", delay, manual, indent=2)

    sk = SigningKey.generate(curve=SECP256k1)
    priv = sk.privkey.secret_multiplier
    say(f"Generated test private key priv = {bigint_fmt(priv)}", delay, manual, indent=2)

    bad_k = 0x1A2B3C4D5E6F
    dots(f"Reusing the SAME bad nonce k = {hex(bad_k)} for both signatures", manual=manual, indent=2)

    R = bad_k * G
    Rx = R.x() % n
    r = Rx % n

    block("Compute r from R = k * G", delay, manual)
    say("R = k * G (elliptic curve scalar multiplication)", delay, manual, indent=2)
    say(f"R.x = {bigint_fmt(R.x())}", delay, manual, indent=4)
    say(f"R.y = {bigint_fmt(R.y())}", delay, manual, indent=4)
    say(f"r = R.x mod n = {bigint_fmt(r)}", delay, manual, indent=2)

    m1 = b"Message number one (same key)"
    m2 = b"Message number two (same key)"
    z1 = zhash(m1, n)
    z2 = zhash(m2, n)

    block("Hash messages (z values)", delay, manual)
    say(f"z1 = SHA256(m1) mod n = {bigint_fmt(z1)}", delay, manual, indent=2)
    say(f"z2 = SHA256(m2) mod n = {bigint_fmt(z2)}", delay, manual, indent=2)

    block("Compute signatures s1, s2", delay, manual)
    k_inv = inverse_mod(bad_k, n)
    say("Formula: s = k^{-1} * (z + r * priv)  (mod n)", delay, manual, indent=2)
    s1 = (k_inv * (z1 + (r * priv) % n)) % n
    s2 = (k_inv * (z2 + (r * priv) % n)) % n
    say(f"s1 = {bigint_fmt(s1)}", delay, manual, indent=2)
    say(f"s2 = {bigint_fmt(s2)}", delay, manual, indent=2)
    say(f"Note: r is identical for both signatures: r = {bigint_fmt(r)}", delay, manual, indent=2)

    block("Recover k from two signatures with SAME r, SAME key", delay, manual)
    say("We have:", delay, manual, indent=2)
    say("  s1 = k^{-1}*(z1 + r*priv)", delay, manual, indent=4)
    say("  s2 = k^{-1}*(z2 + r*priv)", delay, manual, indent=4)
    say("Subtract:", delay, manual, indent=2)
    say("  s1 - s2 = k^{-1}*(z1 - z2)", delay, manual, indent=4)
    say("Rearrange:", delay, manual, indent=2)
    say("  k = (z1 - z2) * (s1 - s2)^{-1}  (mod n)", delay, manual, indent=4)

    s_diff = (s1 - s2) % n
    z_diff = (z1 - z2) % n
    inv_sdiff = inverse_mod(s_diff, n)
    k_rec = (z_diff * inv_sdiff) % n

    dots("Computing s1-s2, z1-z2, inverse, and k ...", manual=manual, indent=2)
    say(f"s1 - s2 (mod n) = {bigint_fmt(s_diff)}", delay, manual, indent=2)
    say(f"z1 - z2 (mod n) = {bigint_fmt(z_diff)}", delay, manual, indent=2)
    say(f"(s1 - s2)^-1 mod n = {bigint_fmt(inv_sdiff)}", delay, manual, indent=2)
    say(f"Recovered k = {bigint_fmt(k_rec)}", delay, manual, indent=2)
    say(f"Original  k = {bigint_fmt(bad_k % n)}", delay, manual, indent=2)
    say(f"Match? -> {k_rec == (bad_k % n)}", delay, manual, indent=2)

    block("Recover private key", delay, manual)
    say("Formula: priv = (s1*k - z1) * r^{-1}  (mod n)", delay, manual, indent=2)
    inv_r = inverse_mod(r, n)
    numer = (s1 * k_rec - z1) % n
    priv_rec = (numer * inv_r) % n
    dots("Computing r^{-1}, numerator, and final priv ...", manual=manual, indent=2)
    say(f"r^{-1} mod n = {bigint_fmt(inv_r)}", delay, manual, indent=2)
    say(f"(s1*k - z1) mod n = {bigint_fmt(numer)}", delay, manual, indent=2)
    say(f"Recovered priv = {bigint_fmt(priv_rec)}", delay, manual, indent=2)
    say(f"Original  priv = {bigint_fmt(priv)}", delay, manual, indent=2)
    say(f"Match? -> {priv_rec == priv}", delay, manual, indent=2)

    block("Result", delay, manual)
    say("✔️  Real LL attack confirmed: nonce reuse with the SAME key leaks the private key.", delay, manual, indent=2)
    say("❗ Fix: use RFC6979 deterministic k or a strong CSPRNG; never reuse k.", delay, manual, indent=2)

def main():
    ap = argparse.ArgumentParser(description="LL attack (ECDSA nonce reuse) step-by-step demo")
    ap.add_argument("--delay", type=float, default=0.9, help="seconds between lines (ignored in --manual)")
    ap.add_argument("--manual", action="store_true", help="press Enter after each line instead of timing")
    args = ap.parse_args()

    demo_false_pattern(args.delay, args.manual)
    demo_real_reuse(args.delay, args.manual)

if __name__ == "__main__":
    main()
