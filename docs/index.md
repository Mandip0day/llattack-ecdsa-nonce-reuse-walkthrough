# LLAttack (ECDSA Nonce Reuse) — Docs

This site mirrors the README and is ready for GitHub Pages (use `/docs` root).

## Run the walkthrough
```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
python scripts/llattack_walkthrough.py --manual
```

## Key equations
- `r = (k·G).x mod n`
- `s = k^{-1} · (z + r·priv)  mod n`
- If same key + same k across two messages:
  - `k = (z1 − z2) · (s1 − s2)^{-1}  (mod n)`
  - `priv = (s1·k − z1) · r^{-1}      (mod n)`

## Prevention
Use RFC 6979 deterministic nonces or a strong CSPRNG; never reuse `k`.
