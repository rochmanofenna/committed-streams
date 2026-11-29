"""Openings: reveal any set of leaves of a committed call and prove each one,
without revealing anything else.

Openings need not be contiguous. "The tool returned X, and then the model
said Y" opens one request_message leaf and a few content leaves. Gaps are
reported explicitly, so a verifier always knows when something in between
was withheld.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass, field

from .committer import Leaf, leaf_hashes_for
from .hashing import (
    CONTENT,
    KINDS,
    REASONING,
    REFUSAL,
    REQUEST_KINDS,
    REQUEST_MESSAGE,
    REQUEST_META,
    TOOL_CALL,
    TOOL_CALL_ASSEMBLED,
    decode_text,
    derive_salt,
    encode_text,
    leaf_hash,
    leaf_hash_from_inner,
    leaf_inner,
)
from .receipt import Receipt
from .tree import inclusion_paths, verify_inclusion

OPENING_VERSION = "stc-opening/3"


def make_opening(receipt: Receipt, seed: bytes, leaves: list[Leaf], indices: Iterable[int],
                 times: list[int] | None = None, redact: Iterable[int] = ()) -> dict:
    """Prover side. `leaves` (and their arrival `times`) are the full stored transcript.

    Leaves in `indices` are included; those also in `redact` show only their kind,
    position and arrival time (content hidden behind its inner hash).
    """
    redact = set(redact)
    idx = sorted(set(indices) | redact)
    if not idx:
        raise ValueError("nothing to open")
    if len(leaves) != receipt.n_leaves:
        raise ValueError("transcript length does not match receipt")
    if idx[0] < 0 or idx[-1] >= len(leaves):
        raise ValueError(f"leaf index out of range for a call of {len(leaves)} leaves")
    times = times if times is not None else [0] * len(leaves)
    paths = inclusion_paths(idx, leaf_hashes_for(seed, leaves, times))
    out = []
    for i, path in zip(idx, paths):
        entry: dict = {"index": i, "kind": leaves[i][0], "t_ms": times[i]}
        if i in redact:
            entry |= {"redacted": True, "inner": leaf_inner(derive_salt(seed, i), leaves[i][1]).hex()}
        else:
            entry |= {"payload": decode_text(leaves[i][1]), "salt": derive_salt(seed, i).hex()}
        entry["path"] = [p.hex() for p in path]
        out.append(entry)
    return {"version": OPENING_VERSION, "receipt": receipt.to_dict(), "leaves": out}


@dataclass
class VerificationResult:
    ok: bool
    errors: list[str] = field(default_factory=list)
    receipt: Receipt | None = None
    leaves: list[dict] = field(default_factory=list)  # verified {index, kind, payload, t_ms}
    redacted: list[dict] = field(default_factory=list)  # verified {index, kind, t_ms}: content withheld
    gaps: list[tuple[int, int]] = field(default_factory=list)  # withheld [a, b) ranges between opened leaves
    full_request: bool = False
    full_response: bool = False

    @property
    def text(self) -> str:
        """Opened model text (content leaves only), in order."""
        return "".join(leaf["payload"] for leaf in self.leaves if leaf["kind"] == CONTENT)

    def assembled(self) -> dict:
        return assemble(self.leaves)

    def timing(self) -> dict:
        """Uses redacted pieces too: their arrival times are proven even though their content isn't shown."""
        both = sorted(self.leaves + self.redacted, key=lambda leaf: leaf["index"])
        return timing(both, self.receipt.n_request_leaves if self.receipt else 0)


def verify_opening(opening: dict, trusted_public_key: str | None = None) -> VerificationResult:
    """Verifier side. Needs nothing but the opening (and, ideally, the provider's pinned public key)."""
    if opening.get("version") != OPENING_VERSION:
        return VerificationResult(False, [f"unknown opening version {opening.get('version')!r}"])
    try:
        receipt = Receipt.from_dict(opening["receipt"])
    except (KeyError, TypeError) as e:
        return VerificationResult(False, [f"malformed receipt: {e}"])

    errors: list[str] = []
    if not receipt.verify_signature(trusted_public_key):
        errors.append("receipt signature invalid" + (" or signed by an untrusted key" if trusted_public_key else ""))
    if not 0 <= receipt.n_request_leaves <= receipt.n_leaves:
        errors.append("receipt has inconsistent leaf counts")

    root = bytes.fromhex(receipt.root)
    verified: list[dict] = []
    redacted: list[dict] = []
    prev, prev_t = -1, -1
    for leaf in opening.get("leaves", []):
        try:
            i, kind, t_ms = leaf["index"], leaf["kind"], leaf["t_ms"]
            if kind not in KINDS:
                raise ValueError(f"kind {kind!r} is not a call leaf kind")
            is_redacted = leaf.get("redacted") is True
            if is_redacted:
                payload = None
                h = leaf_hash_from_inner(i, kind, t_ms, bytes.fromhex(leaf["inner"]))
            else:
                payload = leaf["payload"]
                h = leaf_hash(i, bytes.fromhex(leaf["salt"]), kind, encode_text(payload), t_ms)
            path = [bytes.fromhex(p) for p in leaf["path"]]
        except (KeyError, ValueError, TypeError) as e:
            errors.append(f"malformed leaf: {e}")
            continue
        if not isinstance(i, int) or i <= prev:
            errors.append("leaf indices must be strictly increasing")
            continue
        if t_ms < prev_t:
            errors.append(f"leaf {i}: timestamp goes backwards")
            continue
        prev, prev_t = i, t_ms
        if not verify_inclusion(i, receipt.n_leaves, h, path, root):
            errors.append(f"leaf {i}: inclusion proof does not match receipt root")
            continue
        is_request_slot = i < receipt.n_request_leaves
        if is_request_slot != (kind in REQUEST_KINDS):
            errors.append(f"leaf {i}: kind {kind!r} in the wrong section of the call")
            continue
        if is_redacted:
            redacted.append({"index": i, "kind": kind, "t_ms": t_ms})
        else:
            verified.append({"index": i, "kind": kind, "payload": payload, "t_ms": t_ms})

    if not opening.get("leaves"):
        errors.append("opening reveals no leaves")

    opened = sorted(leaf["index"] for leaf in verified + redacted)
    gaps = [(a + 1, b) for a, b in zip(opened, opened[1:]) if b > a + 1]
    opened_set = set(opened)
    ok = not errors
    return VerificationResult(
        ok=ok,
        errors=errors,
        receipt=receipt,
        leaves=verified if ok else [],
        redacted=redacted if ok else [],
        gaps=gaps,
        full_request=ok and all(i in opened_set for i in range(receipt.n_request_leaves)),
        full_response=ok and receipt.n_leaves > receipt.n_request_leaves
        and all(i in opened_set for i in range(receipt.n_request_leaves, receipt.n_leaves)),
    )


def group_tool_call_deltas(deltas: list[tuple[int, dict]]) -> list[dict]:
    """Rebuild tool calls from (leaf_index, delta) pairs, in order of first appearance.

    Deltas are grouped by their `index`, and a delta carrying a different `id`
    than the current call at that index starts a new call (some providers
    stream every parallel call at index 0).
    """
    calls: list[dict] = []
    current: dict[int, dict] = {}
    for leaf_index, d in deltas:
        if not isinstance(d, dict):
            continue
        idx, cid = d.get("index", 0), d.get("id")
        c = current.get(idx)
        if c is None or (cid and c["id"] and cid != c["id"]):
            c = current[idx] = {"index": idx, "id": None, "type": "function", "name": "", "arguments": "",
                                "delta_leaves": []}
            calls.append(c)
        c["id"] = c["id"] or cid
        c["type"] = d.get("type") or c["type"]
        fn = d.get("function") or {}
        c["name"] += fn.get("name") or ""
        c["arguments"] += fn.get("arguments") or ""
        c["delta_leaves"].append(leaf_index)
    return calls


def assemble(leaves: list[dict]) -> dict:
    """Group verified leaves into a readable view: request, text, reasoning, tool calls.

    A tool call is complete only when its `tool_call_assembled` leaf is opened.
    Calls rebuilt from opened deltas alone are marked `partial`, because the
    verifier can't tell whether later deltas were withheld.
    """
    out: dict = {"request_meta": None, "request_messages": [], "content": "", "reasoning": "", "refusal": "",
                 "tool_calls": []}
    deltas: list[tuple[int, dict]] = []
    full: list[tuple[int, dict]] = []
    for leaf in leaves:
        kind, payload = leaf["kind"], leaf["payload"]
        if kind == REQUEST_META:
            out["request_meta"] = json.loads(payload)
        elif kind == REQUEST_MESSAGE:
            out["request_messages"].append({"leaf": leaf["index"], "message": json.loads(payload)})
        elif kind == CONTENT:
            out["content"] += payload
        elif kind == REASONING:
            out["reasoning"] += payload
        elif kind == REFUSAL:
            out["refusal"] += payload
        elif kind == TOOL_CALL:
            deltas.append((leaf["index"], json.loads(payload)))
        elif kind == TOOL_CALL_ASSEMBLED:
            full.append((leaf["index"], json.loads(payload)))
    covered = {i for _, c in full for i in c.get("delta_leaves") or []}
    calls = [((c.get("delta_leaves") or [pos])[0], c, False) for pos, c in full]
    calls += [(c["delta_leaves"][0], c, True)
              for c in group_tool_call_deltas([(i, d) for i, d in deltas if i not in covered])]
    for _, c, partial in sorted(calls, key=lambda t: t[0]):
        out["tool_calls"].append({"id": c.get("id"), "name": c.get("name", ""), "arguments": c.get("arguments", ""),
                                  "index": c.get("index", 0), "partial": partial})
    return out


GENERATED_KINDS = (CONTENT, REASONING, REFUSAL, TOOL_CALL)  # pieces the model produced


def timing(leaves: list[dict], n_request_leaves: int) -> dict:
    """Latency view of opened response leaves (milliseconds since the request was sent).

    Exact for a fully opened response; for a partial opening it describes only what was opened.
    """
    ts = [leaf["t_ms"] for leaf in leaves if leaf["index"] >= n_request_leaves and leaf["kind"] in GENERATED_KINDS]
    if not ts:
        return {"first_ms": None, "last_ms": None, "max_gap_ms": None, "max_gap_after_piece": None, "pieces": 0}
    gaps = [(b - a, k) for k, (a, b) in enumerate(zip(ts, ts[1:]), start=1)]
    gap, after = max(gaps) if gaps else (0, None)
    return {"first_ms": ts[0], "last_ms": ts[-1], "max_gap_ms": gap, "max_gap_after_piece": after, "pieces": len(ts)}


def char_span_to_leaves(leaves: list[tuple[str, str]], char_start: int, char_end: int) -> list[int]:
    """Leaf indices covering characters [char_start, char_end) of the model's text (content leaves).

    Returns the contiguous leaf range from the first to the last covering content leaf, so any
    reasoning or tool-call leaves interleaved inside the quote are opened too and nothing is
    silently skipped.
    """
    if char_start >= char_end:
        raise ValueError("empty character span")
    pos, first, last = 0, None, None
    for i, (kind, text) in enumerate(leaves):
        if kind != CONTENT:
            continue
        nxt = pos + len(text)
        if first is None and nxt > char_start:
            first = i
        if nxt >= char_end:
            last = i
            break
        pos = nxt
    if first is None or last is None:
        raise ValueError("character span out of range")
    return list(range(first, last + 1))


def select_indices(
    receipt: Receipt,
    leaves: list[tuple[str, str]],
    *,
    start: int | None = None,
    end: int | None = None,
    char_start: int | None = None,
    char_end: int | None = None,
    indices: Iterable[int] = (),
    kinds: Iterable[str] = (),
    include_request: bool = False,
) -> list[int]:
    """Union of selectors. With no selector at all, opens the whole response (not the request)."""
    chosen: set[int] = set(indices)
    if start is not None or end is not None:
        s = receipt.n_request_leaves if start is None else start
        e = receipt.n_leaves if end is None else end
        if not 0 <= s < e <= receipt.n_leaves:
            raise ValueError(f"invalid span [{s}, {e})")
        chosen.update(range(s, e))
    if char_start is not None and char_end is not None:
        chosen.update(char_span_to_leaves(leaves, char_start, char_end))
    kinds = set(kinds)
    if bad := kinds - set(KINDS):
        raise ValueError(f"unknown kinds: {sorted(bad)}")
    if TOOL_CALL in kinds:
        kinds.add(TOOL_CALL_ASSEMBLED)  # deltas alone can't show a call is complete
    chosen.update(i for i, (k, _) in enumerate(leaves) if k in kinds)
    if include_request:
        chosen.update(range(receipt.n_request_leaves))
    if not chosen and not any(v is not None for v in (start, end, char_start, char_end)) and not kinds:
        chosen.update(range(receipt.n_request_leaves, receipt.n_leaves))
    if not chosen:
        raise ValueError("selection matched no leaves")
    return sorted(chosen)
