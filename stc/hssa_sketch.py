"""Reference implementation of the HSSA-STC polynomial sketches, kept only to
document why receipts don't rely on them.

In the original scheme the challenges r_j come from H("bef-init" || ctx), so
they are fixed before any data arrives. A committer who knows r_j can pick a
nonzero error vector e whose polynomial E(X) vanishes at every r_j (the
coefficients of prod_j (X - r_j)), so v and v + e have identical sketches.
Schwartz-Zippel doesn't apply because r is not random relative to the
adversary's choice. Binding has to come from the hashes (see
tests/test_sketch_forgery.py).

The sketches are still useful as mergeable fingerprints when the verifier
picks r, or when the threat is faulty hardware rather than a lying committer.
"""

from __future__ import annotations

import hashlib

P = (1 << 61) - 1  # Mersenne prime used in the HSSA prototype


def init_challenges(ctx: bytes, m: int) -> list[int]:
    root = hashlib.sha256(b"bef-init" + ctx).digest()
    out = []
    j = 0
    while len(out) < m:
        r = int.from_bytes(hashlib.sha256(root + b"bef-challenge" + j.to_bytes(4, "big")).digest(), "big") % P
        if r:
            out.append(r)
        j += 1
    return out


def sketch(v: list[int], r: int) -> int:
    s, pw = 0, 1
    for x in v:
        s = (s + x * pw) % P
        pw = (pw * r) % P
    return s


def sketches(v: list[int], rs: list[int]) -> list[int]:
    return [sketch(v, r) for r in rs]


def vanishing_poly(rs: list[int]) -> list[int]:
    """Coefficients (low degree first) of prod_j (X - r_j) over F_p."""
    coeffs = [1]
    for r in rs:
        nxt = [0] * (len(coeffs) + 1)
        for i, c in enumerate(coeffs):
            nxt[i] = (nxt[i] - r * c) % P
            nxt[i + 1] = (nxt[i + 1] + c) % P
        coeffs = nxt
    return coeffs


def forge_collision(v: list[int], rs: list[int]) -> list[int]:
    """Return v' != v with sketches(v') == sketches(v) for the known challenges."""
    e = vanishing_poly(rs)
    if len(e) > len(v):
        raise ValueError("trace too short for this many challenges")
    return [(x + (e[i] if i < len(e) else 0)) % P for i, x in enumerate(v)]
