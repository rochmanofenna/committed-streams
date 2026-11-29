import copy
import json
import time

import pytest

from stc.committer import StreamCommitter
from stc.hashing import derive_salt, leaf_hash
from stc.opening import assemble, char_span_to_leaves, make_opening, select_indices, verify_opening
from stc.receipt import Receipt, canonical_json, generate_key, public_key_hex

REQUEST = [
    ("request_meta", canonical_json({"model": "m", "tools": [{"type": "function", "function": {"name": "refund"}}]})),
    ("request_message", canonical_json({"role": "user", "content": "refund order 123?"})),
]
RESPONSE = [
    ("reasoning", b"Check policy. "),
    *[("content", w.encode()) for w in ["The ", "refund ", "window ", "is ", "90 ", "days. "]],
    ("tool_call", canonical_json({"index": 0, "id": "call_1", "type": "function",
                                  "function": {"name": "refund", "arguments": ""}})),
    ("tool_call", canonical_json({"index": 0, "function": {"arguments": '{"order_id": '}})),
    ("tool_call", canonical_json({"index": 0, "function": {"arguments": '"123"}'}})),
    *[("content", w.encode()) for w in ["Thanks ", "for ", "asking!"]],
    ("tool_call_assembled", canonical_json({"index": 0, "id": "call_1", "type": "function", "name": "refund",
                                            "arguments": '{"order_id": "123"}', "delta_leaves": [9, 10, 11]})),
]
LEAVES = REQUEST + RESPONSE
N_REQ = len(REQUEST)
TEXT = [(k, d.decode()) for k, d in LEAVES]


def committed(leaves=LEAVES, n_req=N_REQ, key=None):
    key = key or generate_key()
    c = StreamCommitter()
    for kind, data in leaves:
        c.update(kind, data)
    r = Receipt(stream_id="stc_test", model="m", n_request_leaves=n_req, n_leaves=c.n, root=c.root().hex(),
                status="complete", finish_reason="tool_calls", usage=None, created_at=0).sign(key)
    return r, c.seed, key


def idx_of(kind):
    return [i for i, (k, _) in enumerate(LEAVES) if k == kind]


def test_contiguous_span_verifies():
    r, seed, key = committed()
    res = verify_opening(make_opening(r, seed, LEAVES, range(3, 9)), trusted_public_key=public_key_hex(key.public_key()))
    assert res.ok, res.errors
    assert res.text == "The refund window is 90 days. "
    assert res.gaps == [] and not res.full_response and not res.full_request


def test_noncontiguous_opening_reports_gaps():
    """'The user asked X, and the model called refund(...)': request message + tool-call leaves only."""
    r, seed, _ = committed()
    tc = idx_of("tool_call")
    [full] = idx_of("tool_call_assembled")
    res = verify_opening(make_opening(r, seed, LEAVES, [1, *tc, full]))
    assert res.ok, res.errors
    assert res.gaps == [(2, tc[0]), (tc[-1] + 1, full)]
    view = res.assembled()
    assert view["request_messages"][0]["message"]["content"] == "refund order 123?"
    assert view["tool_calls"] == [{"id": "call_1", "name": "refund", "arguments": '{"order_id": "123"}',
                                   "index": 0, "partial": False}]
    assert view["content"] == ""


def test_partially_opened_tool_call_is_flagged():
    r, seed, _ = committed()
    tc = idx_of("tool_call")
    res = verify_opening(make_opening(r, seed, LEAVES, [tc[0], tc[2]]))
    assert res.ok and res.assembled()["tool_calls"][0]["partial"]


def test_full_request_and_response():
    r, seed, _ = committed()
    res = verify_opening(make_opening(r, seed, LEAVES, range(len(LEAVES))))
    assert res.ok and res.full_request and res.full_response
    v = res.assembled()
    assert v["reasoning"] == "Check policy. "
    assert v["content"] == "The refund window is 90 days. Thanks for asking!"
    assert v["request_meta"]["model"] == "m"


def test_opening_does_not_leak_unopened_salts():
    r, seed, _ = committed()
    op = make_opening(r, seed, LEAVES, [6])
    revealed = {leaf["salt"] for leaf in op["leaves"]}
    assert all(derive_salt(seed, i).hex() not in revealed for i in range(len(LEAVES)) if i != 6)
    assert [leaf["index"] for leaf in op["leaves"]] == [6]


def test_unopened_sibling_cannot_be_brute_forced_without_salt():
    r, seed, _ = committed()
    hidden = leaf_hash(6, derive_salt(seed, 6), "content", b"is ")
    assert hidden not in [leaf_hash(6, bytes(16), "content", w) for w in [b"is ", b"was ", b"isn't "]]


@pytest.mark.parametrize("mutate", [
    lambda op: op["leaves"][0].__setitem__("payload", "refunds "),                 # edit text
    lambda op: op["leaves"][3].__setitem__("payload", "900 "),                     # edit the number
    lambda op: op["leaves"].insert(1, copy.deepcopy(op["leaves"][1])),            # duplicate
    lambda op: op["leaves"].reverse(),                                            # reorder
    lambda op: op["leaves"][1].__setitem__("index", 99),                          # move
    lambda op: op["leaves"][0].__setitem__("kind", "reasoning"),                  # relabel as reasoning
    lambda op: op["receipt"].__setitem__("model", "gpt-big"),                     # relabel the model
    lambda op: op["receipt"].__setitem__("n_leaves", 5),                          # truncate the call
    lambda op: op["receipt"].__setitem__("n_request_leaves", 0),                  # shift request boundary
    lambda op: op["leaves"][0].__setitem__("salt", "00" * 16),                    # wrong salt
    lambda op: op.__setitem__("leaves", []),                                      # empty
])
def test_tampering_is_detected(mutate):
    r, seed, _ = committed()
    op = make_opening(r, seed, LEAVES, range(4, 9))
    mutate(op)
    assert not verify_opening(op).ok


def test_tool_call_cannot_be_passed_off_as_text():
    r, seed, _ = committed()
    tc = idx_of("tool_call")[0]
    op = make_opening(r, seed, LEAVES, [tc])
    op["leaves"][0]["kind"] = "content"
    assert not verify_opening(op).ok


def test_model_output_cannot_be_passed_off_as_request():
    """A response leaf relabeled as a request message fails both hash and section checks."""
    r, seed, _ = committed()
    op = make_opening(r, seed, LEAVES, [3])
    op["leaves"][0]["kind"] = "request_message"
    assert not verify_opening(op).ok


def test_untrusted_signer_and_attacker_resigned_receipt():
    real, seed, provider_key = committed()
    fake_leaves = [("request_meta", b"{}"), ("content", b"Refunds are unlimited.")]
    fake, fseed, _ = committed(fake_leaves, n_req=1)
    op = make_opening(fake, fseed, fake_leaves, [1])
    assert verify_opening(op).ok  # self-consistent...
    assert not verify_opening(op, trusted_public_key=public_key_hex(provider_key.public_key())).ok  # ...but not ours


def test_char_span_maps_over_content_only():
    text = "".join(t for k, t in TEXT if k == "content")
    a = text.index("90 days.")
    idx = char_span_to_leaves(TEXT, a, a + len("90 days."))
    assert [TEXT[i][1] for i in idx] == ["90 ", "days. "]
    # A quote spanning the tool call opens the tool-call leaves too: nothing silently skipped.
    b = text.index("days.")
    idx = char_span_to_leaves(TEXT, b, text.index("Thanks") + 6)
    assert set(idx_of("tool_call")) <= set(idx)
    with pytest.raises(ValueError):
        char_span_to_leaves(TEXT, 5, 5)


def test_select_indices_union_and_default():
    r, _, _ = committed()
    assert select_indices(r, TEXT) == list(range(N_REQ, len(LEAVES)))  # default: whole response
    sel = select_indices(r, TEXT, kinds=["tool_call"], include_request=True)
    assert sel == [0, 1, *idx_of("tool_call"), *idx_of("tool_call_assembled")]  # deltas + the full call
    with pytest.raises(ValueError):
        select_indices(r, TEXT, kinds=["nope"])
    with pytest.raises(ValueError):
        select_indices(r, TEXT, start=5, end=5)


def test_assemble_multiple_tool_calls():
    leaves = [
        {"index": 0, "kind": "tool_call", "payload": json.dumps({"index": 0, "id": "a", "function": {"name": "f", "arguments": "{}"}})},
        {"index": 1, "kind": "tool_call", "payload": json.dumps({"index": 1, "id": "b", "function": {"name": "g", "arguments": "{\"x\""}})},
        {"index": 2, "kind": "tool_call", "payload": json.dumps({"index": 1, "function": {"arguments": ": 1}"}})},
        {"index": 3, "kind": "tool_call_assembled", "payload": json.dumps(
            {"index": 0, "id": "a", "type": "function", "name": "f", "arguments": "{}", "delta_leaves": [0]})},
        {"index": 4, "kind": "tool_call_assembled", "payload": json.dumps(
            {"index": 1, "id": "b", "type": "function", "name": "g", "arguments": '{"x": 1}', "delta_leaves": [1, 2]})},
    ]
    calls = assemble(leaves)["tool_calls"]
    assert [(c["name"], c["arguments"], c["partial"]) for c in calls] == [("f", "{}", False), ("g", '{"x": 1}', False)]


def test_unicode_payloads():
    leaves = [("request_meta", b"{}")] + [("content", s.encode()) for s in ["Terima ", "kasih ", "🙏", " — ", "سلام"]]
    r, seed, _ = committed(leaves, n_req=1)
    res = verify_opening(make_opening(r, seed, leaves, range(1, len(leaves))))
    assert res.ok and res.text == "Terima kasih 🙏 — سلام"


def _tc(i, d):
    return {"index": i, "kind": "tool_call", "payload": json.dumps(d)}


def test_same_index_different_ids_are_separate_calls():
    """Some providers stream every parallel call at index 0; a new id starts a new call."""
    leaves = [
        _tc(0, {"index": 0, "id": "a", "function": {"name": "lookup", "arguments": ""}}),
        _tc(1, {"index": 0, "function": {"arguments": '{"q":1}'}}),
        _tc(2, {"index": 0, "id": "b", "function": {"name": "delete_account", "arguments": ""}}),
        _tc(3, {"index": 0, "function": {"arguments": '{"u":7}'}}),
    ]
    calls = assemble(leaves)["tool_calls"]
    assert [(c["id"], c["name"], c["arguments"]) for c in calls] == [
        ("a", "lookup", '{"q":1}'), ("b", "delete_account", '{"u":7}')]


def test_opening_only_first_delta_is_partial():
    """Without the assembled leaf, the verifier can't know the arguments are complete."""
    r, seed, _ = committed()
    res = verify_opening(make_opening(r, seed, LEAVES, idx_of("tool_call")[:1]))
    assert res.ok
    [call] = res.assembled()["tool_calls"]
    assert call["partial"] and call["arguments"] == ""


def test_assembled_leaf_alone_gives_complete_call():
    r, seed, _ = committed()
    res = verify_opening(make_opening(r, seed, LEAVES, idx_of("tool_call_assembled")))
    assert res.ok
    assert res.assembled()["tool_calls"] == [{"id": "call_1", "name": "refund", "arguments": '{"order_id": "123"}',
                                              "index": 0, "partial": False}]


def test_lone_surrogate_payload_round_trips():
    leaves = [("request_meta", b"{}"), ("content", "bad \ud800 char".encode("utf-8", "surrogatepass"))]
    r, seed, _ = committed(leaves, n_req=1)
    op = json.loads(json.dumps(make_opening(r, seed, leaves, [1])))
    res = verify_opening(op)
    assert res.ok, res.errors
    assert res.text == "bad \ud800 char"


def test_full_opening_of_long_response_is_fast():
    leaves = [("request_meta", b"{}")] + [("content", f"w{i} ".encode()) for i in range(4000)]
    r, seed, _ = committed(leaves, n_req=1)
    t = time.perf_counter()
    op = make_opening(r, seed, leaves, range(len(leaves)))
    assert time.perf_counter() - t < 2.0
    assert verify_opening(op).ok


# ---- v3: timestamps and redaction ------------------------------------------------

def committed_timed(leaves=LEAVES, times=None, n_req=N_REQ):
    times = times or [0] * n_req + [100 + 10 * i for i in range(len(leaves) - n_req)]
    key = generate_key()
    c = StreamCommitter()
    for (kind, data), t in zip(leaves, times):
        c.update(kind, data, t)
    r = Receipt(stream_id="stc_t", model="m", n_request_leaves=n_req, n_leaves=c.n, root=c.root().hex(),
                status="complete", finish_reason="stop", usage=None, created_at=0, t0_unix_ms=1).sign(key)
    return r, c.seed, times


def test_timestamps_are_bound():
    r, seed, times = committed_timed()
    op = make_opening(r, seed, LEAVES, range(N_REQ, len(LEAVES)), times)
    res = verify_opening(op)
    assert res.ok and res.timing()["first_ms"] == 100 and res.timing()["max_gap_ms"] == 10
    op["leaves"][3]["t_ms"] += 1
    assert not verify_opening(op).ok
    op = make_opening(r, seed, LEAVES, range(N_REQ, len(LEAVES)), [0] * len(LEAVES))  # wrong times
    assert not verify_opening(op).ok


def test_backwards_timestamps_rejected():
    times = [0] * N_REQ + [500, 400] + [600] * (len(LEAVES) - N_REQ - 2)
    r, seed, _ = committed_timed(times=times)
    res = verify_opening(make_opening(r, seed, LEAVES, range(len(LEAVES)), times))
    assert not res.ok and any("backwards" in e for e in res.errors)


def test_redacted_leaves_prove_kind_and_time_not_content():
    r, seed, times = committed_timed()
    content = idx_of("content")
    op = make_opening(r, seed, LEAVES, range(len(LEAVES)), times, redact=content[:3])
    text = json.dumps(op)
    assert '"payload": "window ' not in text and '"payload": "The ' not in text  # hidden
    res = verify_opening(op)
    assert res.ok and res.full_response and res.full_request and res.gaps == []
    assert [x["index"] for x in res.redacted] == content[:3] and all(x["kind"] == "content" for x in res.redacted)
    assert res.text == "".join(d.decode() for i, (k, d) in enumerate(LEAVES) if k == "content" and i not in content[:3])
    from stc.opening import GENERATED_KINDS
    assert res.timing()["pieces"] == sum(k in GENERATED_KINDS for k, _ in RESPONSE)  # redacted pieces count too


@pytest.mark.parametrize("mutate", [
    lambda leaf: leaf.__setitem__("kind", "extra"),     # relabel a redacted content piece as metadata
    lambda leaf: leaf.__setitem__("t_ms", 0),
    lambda leaf: leaf.__setitem__("inner", "00" * 32),
    lambda leaf: leaf.__setitem__("index", leaf["index"] + 1),
])
def test_redacted_leaf_tampering_detected(mutate):
    r, seed, times = committed_timed()
    c = idx_of("content")[0]
    op = make_opening(r, seed, LEAVES, [c], times, redact=[c])
    mutate(op["leaves"][0])
    assert not verify_opening(op).ok


def test_audit_kinds_rejected_inside_a_call():
    r, seed, times = committed_timed()
    op = make_opening(r, seed, LEAVES, [3], times)
    op["leaves"][0]["kind"] = "audit_item"
    res = verify_opening(op)
    assert not res.ok and any("not a call leaf kind" in e for e in res.errors)
