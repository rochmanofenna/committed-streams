#!/usr/bin/env python3
"""Secondary re-grade of a committed stc audit: also accept thousands separators.

The official results are produced by `stc audit grade` with the grader whose
SHA-256 was committed before any call was made. This script re-grades the same
sealed calls with one change: for "exact" items, digit groups separated by
commas ("98,280", or LaTeX "98{,}280") also count as the expected number ("98280").

Needs the PRIVATE audit folder (testset.jsonl and runs/), so only the auditor
can run it. It prints per-provider counts; nothing from the test set is shown.

    python regrade.py ~/audits/<audit-folder>
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

from stc import graders
from stc.hashing import decode_text
from stc.opening import assemble
from stc.store import Store

THOUSANDS = re.compile(r"(?<=\d)(?:,|\{,\})(?=\d{3}(?!\d))")  # "98,280" or LaTeX "98{,}280"


def response_view(stored) -> dict:
    leaves = [{"index": i, "kind": k, "payload": decode_text(d), "t_ms": t}
              for i, ((k, d), t) in enumerate(zip(stored.leaves, stored.times))]
    view = assemble(leaves)
    view["finish_reason"] = stored.receipt.finish_reason
    return view


def lenient(item: dict, view: dict | None, official_ok: bool | None) -> bool | None:
    """Official verdict, except an exact answer written with thousands separators also passes."""
    if official_ok or view is None or item["grader"].get("type") != "exact":
        return official_ok
    stripped = {**view, "content": THOUSANDS.sub("", view.get("content") or "")}
    return graders.grade(item, stripped)["ok"]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("audit_dir", type=Path, help="private audit folder (contains testset.jsonl and runs/)")
    args = ap.parse_args()
    root: Path = args.audit_dir.expanduser()

    items = {it["id"]: it for it in (json.loads(l) for l in (root / "testset.jsonl").read_text().splitlines() if l.strip())}
    entries = [json.loads(l) for l in (root / "runs" / "manifest.jsonl").read_text().splitlines() if l.strip()]
    final: dict[tuple, dict] = {}
    for e in sorted(entries, key=lambda e: e["attempt"]):  # last attempt wins, as in `stc audit grade`
        final[(e["provider"], e["item_id"], e["sample"])] = e

    store = Store(str(root / "runs" / "store.db"))
    labels: list[str] = []
    stats: dict[str, dict[str, int]] = {}
    still_wrong = 0
    for (label, item_id, _sample), e in final.items():
        if label not in stats:
            labels.append(label)
            stats[label] = {"math_n": 0, "math_off": 0, "math_new": 0, "n": 0, "off": 0, "new": 0}
        item = items[item_id]
        if item["grader"].get("type") == "reference":
            continue  # not used in this audit; needs the baseline view
        view = response_view(store.get(e["stream_id"])) if e["status"] in ("complete", "incomplete") else None
        off = graders.grade(item, view)["ok"] if view is not None else False
        new = lenient(item, view, off)
        s = stats[label]
        s["n"] += 1
        s["off"] += bool(off)
        s["new"] += bool(new)
        if item["category"] == "math":
            s["math_n"] += 1
            s["math_off"] += bool(off)
            s["math_new"] += bool(new)
        still_wrong += not new

    labels.sort(key=lambda x: (x == "baseline", x))
    print(f"{'provider':<10} {'math official':>14} {'math re-graded':>15} {'overall official':>17} {'overall re-graded':>18}")
    for lbl in labels:
        s = stats[lbl]
        print(f"{lbl:<10} {s['math_off']:>8}/{s['math_n']:<5} {s['math_new']:>9}/{s['math_n']:<5} "
              f"{s['off']:>11}/{s['n']:<5} {s['new']:>12}/{s['n']:<5}")
    gained = sum(s["new"] - s["off"] for s in stats.values())
    print(f"\nanswers accepted only because of thousands separators: {gained}")
    print(f"answers still wrong after re-grade: {still_wrong}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
