"""Append-only Merkle tree, compatible with RFC 6962 / RFC 9162.

`StreamingTree` keeps only the peaks of the perfect subtrees seen so far
(O(log n) state) and can produce the root at any moment. That is the
streaming property from HSSA-STC, but with O(log n) openings instead of a
linear hash chain.

The prover, which keeps the full transcript anyway, generates inclusion
proofs from the stored leaf hashes with `inclusion_path`.
"""

from __future__ import annotations

from .hashing import EMPTY_ROOT, node_hash


class StreamingTree:
    def __init__(self) -> None:
        self._peaks: list[tuple[int, bytes]] = []  # (height, hash), heights strictly decreasing
        self.size = 0

    def append(self, leaf: bytes) -> None:
        height, h = 0, leaf
        while self._peaks and self._peaks[-1][0] == height:
            _, left = self._peaks.pop()
            h = node_hash(left, h)
            height += 1
        self._peaks.append((height, h))
        self.size += 1

    def root(self) -> bytes:
        if not self._peaks:
            return EMPTY_ROOT
        acc = self._peaks[-1][1]
        for _, peak in reversed(self._peaks[:-1]):
            acc = node_hash(peak, acc)
        return acc

    @property
    def state_size(self) -> int:
        """Number of hashes held in memory: at most floor(log2 n) + 1."""
        return len(self._peaks)


def _split(n: int) -> int:
    """Largest power of two strictly less than n (n >= 2)."""
    k = 1
    while k << 1 < n:
        k <<= 1
    return k


def merkle_root(leaves: list[bytes]) -> bytes:
    """Reference recursive RFC 6962 Merkle tree hash (MTH)."""
    n = len(leaves)
    if n == 0:
        return EMPTY_ROOT
    if n == 1:
        return leaves[0]
    k = _split(n)
    return node_hash(merkle_root(leaves[:k]), merkle_root(leaves[k:]))


def inclusion_paths(indices: list[int], leaves: list[bytes]) -> list[list[bytes]]:
    """RFC 6962 audit paths for several leaves, sharing subtree hashes.

    Each subtree root is hashed at most once, so opening k leaves costs
    O(n + k log n) instead of O(k * n).
    """
    n = len(leaves)
    for i in indices:
        if not 0 <= i < n:
            raise IndexError("leaf index out of range")
    cache: dict[tuple[int, int], bytes] = {}

    def root(lo: int, hi: int) -> bytes:
        if hi - lo == 1:
            return leaves[lo]
        r = cache.get((lo, hi))
        if r is None:
            mid = lo + _split(hi - lo)
            r = cache[(lo, hi)] = node_hash(root(lo, mid), root(mid, hi))
        return r

    def path(i: int) -> list[bytes]:
        lo, hi, out = 0, n, []
        while hi - lo > 1:
            mid = lo + _split(hi - lo)
            if i < mid:
                out.append(root(mid, hi))
                hi = mid
            else:
                out.append(root(lo, mid))
                lo = mid
        return out[::-1]  # leaf-to-root order

    return [path(i) for i in indices]


def inclusion_path(index: int, leaves: list[bytes]) -> list[bytes]:
    """RFC 6962 audit path for leaf `index` in a tree over `leaves`."""
    return inclusion_paths([index], leaves)[0]


def verify_inclusion(index: int, size: int, leaf: bytes, path: list[bytes], root: bytes) -> bool:
    """RFC 9162 section 2.1.3.2 inclusion-proof verification."""
    if not 0 <= index < size:
        return False
    fn, sn = index, size - 1
    r = leaf
    for p in path:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            if not fn & 1:
                while True:
                    fn >>= 1
                    sn >>= 1
                    if fn & 1 or fn == 0:
                        break
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root
