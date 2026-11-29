import hashlib
import math

import pytest

from stc.committer import StreamCommitter, leaf_hashes_for
from stc.hashing import EMPTY_ROOT
from stc.tree import StreamingTree, inclusion_path, inclusion_paths, merkle_root, verify_inclusion


def leaves(n):
    return [hashlib.sha256(f"leaf{i}".encode()).digest() for i in range(n)]


def test_empty_tree():
    assert StreamingTree().root() == EMPTY_ROOT == merkle_root([])


@pytest.mark.parametrize("n", list(range(1, 70)) + [127, 128, 129, 1000])
def test_streaming_root_matches_rfc6962(n):
    ls = leaves(n)
    t = StreamingTree()
    for h in ls:
        t.append(h)
    assert t.root() == merkle_root(ls)
    assert t.state_size <= int(math.log2(n)) + 1  # O(log n) streaming state


def test_rfc6962_known_vector():
    # RFC 6962 hashes leaves as H(0x00||data); check the structure on a 3-leaf tree.
    a, b, c = (hashlib.sha256(b"\x00" + x).digest() for x in (b"a", b"b", b"c"))
    node = lambda l, r: hashlib.sha256(b"\x01" + l + r).digest()  # noqa: E731
    assert merkle_root([a, b, c]) == node(node(a, b), c)


@pytest.mark.parametrize("n", [1, 2, 3, 5, 8, 13, 31, 64, 100])
def test_inclusion_proofs_all_indices(n):
    ls = leaves(n)
    root = merkle_root(ls)
    for i in range(n):
        path = inclusion_path(i, ls)
        assert verify_inclusion(i, n, ls[i], path, root)
        assert len(path) <= math.ceil(math.log2(n)) if n > 1 else path == []


@pytest.mark.parametrize("n", [1, 2, 3, 5, 8, 13, 31, 64, 100, 129])
def test_batched_inclusion_paths_match_single(n):
    ls = leaves(n)
    idx = list(range(n))
    assert inclusion_paths(idx, ls) == [inclusion_path(i, ls) for i in idx]
    assert inclusion_paths([n - 1, 0], ls) == [inclusion_path(n - 1, ls), inclusion_path(0, ls)]
    with pytest.raises(IndexError):
        inclusion_paths([n], ls)


def test_inclusion_rejects_wrong_leaf_index_size_root():
    n = 37
    ls = leaves(n)
    root = merkle_root(ls)
    path = inclusion_path(10, ls)
    assert not verify_inclusion(10, n, ls[11], path, root)  # wrong leaf
    assert not verify_inclusion(11, n, ls[10], path, root)  # wrong index
    # A size with a different path shape fails. (Sizes with the same shape, e.g. 38, are
    # bound by the signed receipt instead; see test_opening's n_leaves tamper case.)
    assert not verify_inclusion(10, 16, ls[10], path, root)
    assert not verify_inclusion(10, n, ls[10], path, b"\x00" * 32)  # wrong root
    assert not verify_inclusion(10, n, ls[10], path[:-1], root)  # truncated path
    assert not verify_inclusion(n, n, ls[10], path, root)  # out of range


def test_committer_matches_offline_recompute():
    c = StreamCommitter(seed=b"s" * 32)
    chunks = [("content", f"tok{i} ".encode()) for i in range(50)]
    for kind, ch in chunks:
        c.update(kind, ch)
    assert c.root() == merkle_root(leaf_hashes_for(b"s" * 32, chunks))


def test_position_is_bound():
    seed = b"k" * 32
    a = leaf_hashes_for(seed, [("content", b"yes"), ("content", b"no")])
    b = leaf_hashes_for(seed, [("content", b"no"), ("content", b"yes")])
    assert merkle_root(a) != merkle_root(b)


def test_different_seeds_give_unlinkable_roots():
    chunks = [("content", b"same"), ("content", b"text")]
    assert merkle_root(leaf_hashes_for(b"a" * 32, chunks)) != merkle_root(leaf_hashes_for(b"b" * 32, chunks))


def test_kind_is_bound():
    from stc.hashing import leaf_hash
    salt = bytes(16)
    payload = b'{"index":0,"function":{"name":"refund"}}'
    assert leaf_hash(0, salt, "content", payload) != leaf_hash(0, salt, "tool_call", payload)
    with pytest.raises(ValueError):
        leaf_hash(0, salt, "not_a_kind", payload)
