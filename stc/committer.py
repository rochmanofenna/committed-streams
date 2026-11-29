"""One-pass committer for a stream of typed leaves."""

from __future__ import annotations

import secrets

from .hashing import derive_salt, leaf_hash
from .tree import StreamingTree

Leaf = tuple[str, bytes]  # (kind, payload)


class StreamCommitter:
    """Init / Update / Finalize from HSSA-STC, minus the public sketches.

    Memory use is the seed plus O(log n) peak hashes, however long the stream
    gets. The caller stores the leaves separately if it wants to produce
    openings later.
    """

    def __init__(self, seed: bytes | None = None) -> None:
        self.seed = seed if seed is not None else secrets.token_bytes(32)
        self._tree = StreamingTree()

    @property
    def n(self) -> int:
        return self._tree.size

    def update(self, kind: str, data: bytes, t_ms: int = 0) -> bytes:
        """Commit the next leaf (arrived `t_ms` after the call started) and return its hash."""
        index = self._tree.size
        h = leaf_hash(index, derive_salt(self.seed, index), kind, data, t_ms)
        self._tree.append(h)
        return h

    def root(self) -> bytes:
        return self._tree.root()

    @property
    def state_size(self) -> int:
        return self._tree.state_size


def leaf_hashes_for(seed: bytes, leaves: list[Leaf], times: list[int] | None = None) -> list[bytes]:
    """Recompute every leaf hash of a stored transcript (prover side)."""
    times = times if times is not None else [0] * len(leaves)
    if len(times) != len(leaves):
        raise ValueError("times and leaves differ in length")
    return [leaf_hash(i, derive_salt(seed, i), kind, data, t)
            for i, ((kind, data), t) in enumerate(zip(leaves, times))]
