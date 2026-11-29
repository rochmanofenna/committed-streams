"""Regression: why receipts don't rely on the HSSA-STC sketches for binding."""

from stc.committer import leaf_hashes_for
from stc.hssa_sketch import P, forge_collision, init_challenges, sketches, vanishing_poly
from stc.tree import merkle_root


def test_vanishing_poly_has_roots_at_challenges():
    rs = init_challenges(b"ctx", 4)
    e = vanishing_poly(rs)
    for r in rs:
        assert sum(c * pow(r, i, P) for i, c in enumerate(e)) % P == 0


def test_known_challenges_allow_sketch_collision():
    rs = init_challenges(b"some-public-context", m=8)  # fixed before any data arrives
    v = [ord(c) for c in "The refund window is 90 days, no questions asked."]
    v2 = forge_collision(v, rs)
    assert v2 != v
    assert sketches(v2, rs) == sketches(v, rs)  # sketch "binding" broken, at any m


def test_hash_tree_still_catches_the_forgery():
    rs = init_challenges(b"some-public-context", m=8)
    v = [ord(c) for c in "The refund window is 90 days, no questions asked."]
    v2 = forge_collision(v, rs)
    enc = lambda xs: [("content", x.to_bytes(8, "big")) for x in xs]  # noqa: E731
    seed = b"z" * 32
    assert merkle_root(leaf_hashes_for(seed, enc(v))) != merkle_root(leaf_hashes_for(seed, enc(v2)))
