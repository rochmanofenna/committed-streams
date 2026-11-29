"""Deterministic graders for audit items.

The SHA-256 of this file is committed in the audit's testset commitment
before any call is made, so the grading rules can't be changed after the
results are seen. Keep graders pure functions of (item, response view).

A response view is `stc.opening.assemble(...)` output plus `finish_reason`.

Item format (one JSON object per line in testset.jsonl):

    {"id": "math-07", "category": "math",
     "messages": [{"role": "user", "content": "..."}],
     "params": {"max_tokens": 512},            # optional, merged into the request
     "tools": [...],                           # optional, sent as the request's tools
     "grader": {"type": "exact", "answer": "1729"}}

Grader types:
    exact        {"answer": str, "tail_chars": 400}          answer appears as a whole token near the end
    regex        {"pattern": str, "ignore_case": bool}       pattern found in the text
    contains_all {"values": [str], "ignore_case": bool}      every value appears
    needle       {"answer": str}                             case-insensitive substring (long-context recall)
    tool_call    {"name": str, "args": {..}}                 a complete call to `name` whose JSON args include `args`
    long_output  {"line_pattern": str, "expect": int}        at least `expect` lines match (truncation probe)
    reference    {"min_similarity": 0.6}                     similarity to the baseline provider's answer
"""

from __future__ import annotations

import difflib
import json
import re

GRADER_TYPES = ("exact", "regex", "contains_all", "needle", "tool_call", "long_output", "reference")


def _text(view: dict) -> str:
    return view.get("content") or ""


def grade(item: dict, view: dict | None, baseline_view: dict | None = None) -> dict:
    """Return {"ok": True/False/None, "truncated": bool, "detail": str}. ok=None means not gradable."""
    g = item.get("grader") or {}
    kind = g.get("type")
    if view is None:
        return {"ok": False, "truncated": False, "detail": "no response"}
    truncated = view.get("finish_reason") == "length"
    text = _text(view)

    if kind == "exact":
        tail = text[-int(g.get("tail_chars", 400)):]
        ans = str(g["answer"])
        ok = re.search(rf"(?<![\w.]){re.escape(ans)}(?![\w])", tail) is not None
        return {"ok": ok, "truncated": truncated, "detail": f"expected {ans!r} near the end"}

    if kind == "regex":
        flags = re.IGNORECASE if g.get("ignore_case") else 0
        ok = re.search(g["pattern"], text, flags | re.MULTILINE) is not None
        return {"ok": ok, "truncated": truncated, "detail": f"pattern {g['pattern']!r}"}

    if kind == "contains_all":
        hay = text.lower() if g.get("ignore_case") else text
        vals = [v.lower() if g.get("ignore_case") else v for v in g["values"]]
        missing = [v for v in vals if v not in hay]
        return {"ok": not missing, "truncated": truncated, "detail": f"missing {missing}" if missing else "all present"}

    if kind == "needle":
        ok = str(g["answer"]).lower() in text.lower()
        return {"ok": ok, "truncated": truncated, "detail": f"needle {g['answer']!r}"}

    if kind == "tool_call":
        calls = [c for c in view.get("tool_calls") or [] if not c.get("partial")]
        want = g.get("args") or {}
        for c in calls:
            if c.get("name") != g["name"]:
                continue
            try:
                args = json.loads(c.get("arguments") or "{}")
            except json.JSONDecodeError:
                return {"ok": False, "truncated": truncated, "detail": "tool arguments are not valid JSON"}
            if not isinstance(args, dict):
                return {"ok": False, "truncated": truncated, "detail": "tool arguments are not a JSON object"}
            bad = {k: args.get(k) for k, v in want.items() if args.get(k) != v}
            if bad:
                return {"ok": False, "truncated": truncated, "detail": f"wrong args {bad}"}
            fr_ok = view.get("finish_reason") in ("tool_calls", "function_call", None)
            return {"ok": fr_ok, "truncated": truncated,
                    "detail": "ok" if fr_ok else f"finish_reason={view.get('finish_reason')!r}"}
        return {"ok": False, "truncated": truncated, "detail": f"no complete call to {g['name']!r}"}

    if kind == "long_output":
        n = sum(1 for line in text.splitlines() if re.match(g["line_pattern"], line.strip()))
        expect = int(g["expect"])
        return {"ok": n >= expect, "truncated": truncated or n < expect, "detail": f"{n}/{expect} lines"}

    if kind == "reference":
        if baseline_view is None:
            return {"ok": None, "truncated": truncated, "detail": "no baseline response"}
        ratio = difflib.SequenceMatcher(None, _text(baseline_view), text, autojunk=False).ratio()
        thr = float(g.get("min_similarity", 0.6))
        return {"ok": ratio >= thr, "truncated": truncated, "detail": f"similarity {ratio:.2f} (min {thr})",
                "similarity": round(ratio, 4)}

    return {"ok": None, "truncated": truncated, "detail": f"unknown grader {kind!r}"}


def validate_item(item: dict) -> list[str]:
    """Problems with an item's shape (checked before committing the test set)."""
    errs = []
    for k in ("id", "category", "messages", "grader"):
        if k not in item:
            errs.append(f"missing {k!r}")
    g = item.get("grader") or {}
    if g.get("type") not in GRADER_TYPES:
        errs.append(f"grader type must be one of {GRADER_TYPES}")
    required = {"exact": ["answer"], "regex": ["pattern"], "contains_all": ["values"], "needle": ["answer"],
                "tool_call": ["name"], "long_output": ["line_pattern", "expect"], "reference": []}
    for k in required.get(g.get("type"), []):
        if k not in g:
            errs.append(f"grader {g.get('type')!r} needs {k!r}")
    if g.get("type") == "tool_call" and not item.get("tools"):
        errs.append("tool_call items need 'tools'")
    if not isinstance(item.get("messages"), list) or not item.get("messages"):
        errs.append("messages must be a non-empty list")
    return errs
