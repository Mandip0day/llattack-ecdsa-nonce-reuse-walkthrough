# LLAttack (ECDSA Nonce Reuse) — Step‑by‑Step Walkthrough

**Author:** LilMafia (Mandip Guragai)  
**Tagline:** "If `k` repeats, your key leaks."

This repo demonstrates the classic **ECDSA nonce‑reuse** vulnerability (also called repeated‑`r` or LL/"Latin" attack in some communities). When the same ephemeral nonce `k` is used to sign two different messages with the same private key, the private key is recoverable by algebra.

We provide:
- A **terminal demo** that prints each formula and number **one‑by‑one** with delays (or manual Enter‑to‑advance), first showing a **false pattern** case (two different keys share `k` → recovery fails), then the **real** attack (same key, same `k` → recovery succeeds).
- A minimal **quick demo** script without the fancy pacing.
- A small write‑up with math, context, and defenses.

> **Education only**. Use on local/test keys. Don't target real users/systems. Practice responsible disclosure.

---

## Why this matters
ECDSA signatures look like `(r, s)`. They depend on a secret nonce `k`. If a signer ever repeats nonce `k` (producing the same `r`) across two different messages **with the same private key**, algebra reveals the private key. Failures come from bad RNG, broken libraries, or misusing signing APIs.

---

## Install
```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
```

---

## Quickstart (theatrical walkthrough)
```bash
# slow autoplay (0.9s per line)
python scripts/llattack_walkthrough.py

# custom delay
python scripts/llattack_walkthrough.py --delay 1.5

# manual mode (press Enter each line)
python scripts/llattack_walkthrough.py --manual
```

### Quick demo (no pacing)
```bash
python scripts/ecdsa_nonce_reuse_demo.py
```

---

## What you'll see
1. **False pattern myth‑check**: two different private keys, same `k` → naive recovery `k = (z1−z2)*(s1−s2)^{-1}` **fails** because `s1−s2 = k^{-1}(z1−z2 + r(priv1−priv2))`.
2. **Real nonce‑reuse**: same key, same `k` → compute `k` from the two signatures, then recover `priv`.
3. Full equations, every intermediate value, printed slowly for learners.

---

## The math (secp256k1, modulo order `n`)
Given message hash `z`, private key `priv`, and nonce `k`:
- `r = (k·G).x mod n`
- `s = k^{-1} · (z + r·priv)  mod n`

If the same `k` (same `r`) is used for two messages `z1`, `z2` with the **same** `priv`:
```
s1 − s2 = k^{-1} · (z1 − z2)
⇒ k = (z1 − z2) · (s1 − s2)^{-1}  (mod n)
⇒ priv = (s1·k − z1) · r^{-1}      (mod n)
```

If the two signatures are from **different** private keys (even with the same `k`), then:
```
s1 − s2 = k^{-1} · (z1 − z2 + r·(priv1 − priv2))
```
The extra term prevents solving for `k` directly — this is the **false pattern** demo.

---

## Preventing LL/nonce‑reuse attacks
- Use **RFC 6979** deterministic nonces or a strong, well‑seeded **CSPRNG**.
- Never reuse `k` across signatures.
- Use vetted crypto libraries and avoid rolling your own.
- Add monitoring/tests to detect repeated `r` values.

---

## Ethics & scope
This repository is for **education and self‑testing**. Do not attack other people’s keys or wallets. If you discover a real nonce‑reuse issue, follow **responsible disclosure** practices.

---

## License
MIT — see [LICENSE](./LICENSE).
