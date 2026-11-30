"""Command line: keygen, serve, mock-upstream, leaves, open, verify, run, verify-run, audit, verify-challenge."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path


def _headers(args) -> dict:
    return {"authorization": f"Bearer {args.proxy_api_key}"} if getattr(args, "proxy_api_key", None) else {}


def _get(args, path: str, params: dict | None = None) -> dict | None:
    import httpx

    r = httpx.get(f"{args.proxy.rstrip('/')}{path}", params=params or {}, headers=_headers(args))
    if r.status_code != 200:
        print(f"error {r.status_code}: {r.text}", file=sys.stderr)
        return None
    return r.json()


def _emit(obj: dict, out: str | None) -> None:
    text = json.dumps(obj, indent=2, ensure_ascii=False)
    try:
        text.encode()
    except UnicodeEncodeError:  # lone surrogates: escape them, the payload stays verifiable
        text = json.dumps(obj, indent=2)
    if out:
        Path(out).write_text(text)
        print(f"wrote {out}", file=sys.stderr)
    else:
        print(text)


def cmd_keygen(args) -> int:
    from .receipt import generate_key, public_key_hex, save_key

    key = generate_key()
    save_key(key, args.out)
    print(f"wrote {args.out}\npublic key: {public_key_hex(key.public_key())}")
    return 0


def cmd_serve(args) -> int:
    import uvicorn

    from .proxy import ProxyConfig, create_app
    from .receipt import generate_key, load_key, public_key_hex, save_key
    from .store import Store

    key_path = Path(args.key)
    if key_path.exists():
        key = load_key(key_path)
    else:
        key = generate_key()
        save_key(key, key_path)
        print(f"generated new signing key at {key_path}", file=sys.stderr)
    print(f"receipt signing public key: {public_key_hex(key.public_key())}", file=sys.stderr)
    if not args.proxy_api_key:
        print("warning: no STC_PROXY_API_KEY set; anyone who can reach this port can open transcripts",
              file=sys.stderr)
    config = ProxyConfig(args.upstream_base_url, args.upstream_api_key, args.proxy_api_key)
    uvicorn.run(create_app(config, key, Store(args.db)), host=args.host, port=args.port)
    return 0


def cmd_mock_upstream(args) -> int:
    import uvicorn

    from .mock_upstream import create_mock_upstream

    uvicorn.run(create_mock_upstream(delay=args.delay), host=args.host, port=args.port)
    return 0


def cmd_leaves(args) -> int:
    data = _get(args, f"/v1/stc/receipts/{args.id}/leaves")
    if data is None:
        return 1
    n_req = data["n_request_leaves"]
    for leaf in data["leaves"]:
        side = "req " if leaf["index"] < n_req else "resp"
        print(f"{leaf['index']:5}  {side}  {leaf['kind']:19} {leaf['payload'][:90]!r}")
    return 0


def cmd_open(args) -> int:
    params: dict = {"include_request": str(args.include_request).lower()}
    if args.chars:
        a, b = args.chars.split(":")
        params |= {"char_start": int(a), "char_end": int(b)}
    for name in ("start", "end", "indices", "kinds"):
        if getattr(args, name) is not None:
            params[name] = getattr(args, name)
    data = _get(args, f"/v1/stc/receipts/{args.id}/opening", params)
    if data is None:
        return 1
    _emit(data, args.out)
    return 0


def cmd_run(args) -> int:
    data = _get(args, f"/v1/stc/runs/{args.run_id}")
    if data is None:
        return 1
    _emit(data, args.out)
    return 0


def cmd_verify(args) -> int:
    from .opening import verify_opening

    opening = json.loads(Path(args.opening).read_text())
    res = verify_opening(opening, trusted_public_key=args.pubkey)
    if not res.ok:
        print("INVALID")
        for e in res.errors:
            print(f"  - {e}")
        return 1
    r = res.receipt
    assert r is not None
    view = res.assembled()
    print("VALID")
    print(f"  stream:   {r.stream_id}" + (f"   run {r.run_id} step {r.step}" if r.run_id else ""))
    print(f"  model:    {r.model}   status: {r.status} (finish_reason={r.finish_reason})")
    print(f"  signer:   {r.public_key}" + ("" if args.pubkey else "   (NOT pinned; pass --pubkey)"))
    print(f"  opened:   {len(res.leaves)} of {r.n_leaves} leaves"
          + ("   full request" if res.full_request else "") + ("   full response" if res.full_response else ""))
    if res.gaps:
        print(f"  withheld: {', '.join(f'[{a},{b})' for a, b in res.gaps)}")
    if view["request_meta"] is not None:
        print(f"  request params: {json.dumps(view['request_meta'], ensure_ascii=False)[:200]}")
    for m in view["request_messages"]:
        msg = m["message"]
        print(f"  request msg (leaf {m['leaf']}, {msg.get('role')}): {str(msg.get('content'))[:200]!r}")
    if view["reasoning"]:
        print(f"  reasoning: {view['reasoning']!r}")
    for c in view["tool_calls"]:
        print(f"  tool call: {c['name']}({c['arguments']})" + ("   [partially opened]" if c["partial"] else ""))
    if view["refusal"]:
        print(f"  refusal:  {view['refusal']!r}")
    if view["content"]:
        print(f"  text:     {view['content']!r}")
    return 0


def cmd_verify_run(args) -> int:
    from .run import verify_run

    data = json.loads(Path(args.run).read_text())
    receipts = data["receipts"] if isinstance(data, dict) else data
    res = verify_run(receipts, trusted_public_key=args.pubkey)
    if not res.ok:
        print("INVALID RUN")
        for e in res.errors:
            print(f"  - {e}")
        return 1
    print(f"VALID RUN {res.run_id}: steps 1..{res.steps} intact and linked"
          + ("" if args.pubkey else "   (signer NOT pinned; pass --pubkey)"))
    return 0


# ---- audits ---------------------------------------------------------------------------

PUBLISH_HINT = """
Publish it now, before the next step:
  cosign sign-blob --bundle {path}.bundle {path}      # public Sigstore/Rekor log entry (browser login)
  ots stamp {path}                                    # OpenTimestamps (Bitcoin) proof
Then record the Rekor entry URL in {refs}:
  {{"testset_commit": "https://search.sigstore.dev/?logIndex=...", "audit_seal": "..."}}
"""


def _audit_call(fn, *a, **kw):
    from .audit import AuditError

    try:
        return fn(*a, **kw)
    except AuditError as e:
        print(f"error: {e}", file=sys.stderr)
        return None


def cmd_audit_init(args) -> int:
    from .audit import init_audit
    from .receipt import public_key_hex

    ad = init_audit(args.dir)
    print(f"created {ad.root}/ with example config.json, providers.json, testset.jsonl and auditor_key.pem")
    print(f"auditor public key: {public_key_hex(ad.key().public_key())}")
    print("next: edit providers.json and testset.jsonl (keep testset.jsonl private), run `stc audit check`, "
          "then `stc audit commit-testset`")
    return 0


def cmd_audit_check(args) -> int:
    import asyncio

    from .audit import check_providers

    only = [x.strip() for x in args.providers.split(",")] if args.providers else None
    results = _audit_call(asyncio.run, check_providers(args.dir, only=only))
    if results is None:
        return 1
    for r in results:
        mark = "ok  " if r["ok"] else "FAIL"
        extra = []
        if r["status"] and not r["ok"]:
            extra.append(f"HTTP {r['status']}")
        if r["first_ms"] is not None:
            extra.append(f"first piece {r['first_ms'] / 1000:.1f}s")
        if r["served_by"]:
            extra.append(f"served by {r['served_by']}")
        print(f"{mark}  {r['provider']:<10} {r['detail']}" + (f"  [{', '.join(extra)}]" if extra else ""))
        if r.get("warning"):
            print(f"      warning: {r['warning']}")
    bad = [r for r in results if not r["ok"]]
    print(f"\n{len(results) - len(bad)}/{len(results)} providers OK" +
          ("" if not bad else ". Fix the failures before `commit-testset`: providers.json is sealed at commit."))
    return 1 if bad else 0


def cmd_audit_commit(args) -> int:
    from .audit import AuditDir, commit_testset

    doc = _audit_call(commit_testset, args.dir, force=args.force)
    if doc is None:
        return 1
    ad = AuditDir(args.dir)
    print(f"committed {doc['n_items']} items {doc['categories']}")
    print(f"testset_root {doc['testset_root']}")
    print(f"wrote {ad.testset_commit}")
    print(PUBLISH_HINT.format(path=ad.testset_commit, refs=ad.log_refs))
    return 0


def cmd_audit_run(args) -> int:
    import asyncio

    from .audit import run_audit

    only = [x.strip() for x in args.providers.split(",")] if args.providers else None
    summary = _audit_call(asyncio.run, run_audit(args.dir, only=only, on_progress=print if args.verbose else None))
    if summary is None:
        return 1
    print(f"{summary.calls} calls made")
    for lbl, counts in summary.by_provider.items():
        print(f"  {lbl}: {dict(counts)}")
    print("next: `stc audit seal` (do NOT look at responses before sealing)")
    return 0


def cmd_audit_seal(args) -> int:
    from .audit import AuditDir, seal_audit

    doc = _audit_call(seal_audit, args.dir)
    if doc is None:
        return 1
    ad = AuditDir(args.dir)
    print(f"sealed {doc['n_entries']} calls; missing {doc['missing_calls']}")
    print(f"audit_root {doc['audit_root']}")
    print(f"wrote {ad.audit_seal}")
    print(PUBLISH_HINT.format(path=ad.audit_seal, refs=ad.log_refs))
    return 0


def cmd_audit_grade(args) -> int:
    from .audit import AuditDir, grade_audit

    res = _audit_call(grade_audit, args.dir)
    if res is None:
        return 1
    ad = AuditDir(args.dir)
    print((ad.results / "report.md").read_text())
    print(f"wrote {ad.results}/report.md, results.json, calls.jsonl")
    return 0


def cmd_audit_challenge(args) -> int:
    from .audit import AuditDir, make_challenge

    doc = _audit_call(make_challenge, args.dir, args.item, args.provider, sample=args.sample,
                      attempt=args.attempt, anonymize=args.anonymize)
    if doc is None:
        return 1
    ad = AuditDir(args.dir)
    out = args.out or str(ad.challenges / f"{args.provider}_{args.item}_s{args.sample}.json")
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    _emit(doc, out)
    return 0


def cmd_verify_challenge(args) -> int:
    from .audit import verify_challenge

    doc = json.loads(Path(args.challenge).read_text())
    res = verify_challenge(doc, trusted_public_key=args.pubkey)
    if not res.ok:
        print("INVALID")
        for e in res.errors:
            print(f"  - {e}")
        return 1
    commit, seal, refs = doc["testset_commit"], doc["audit_seal"], doc.get("log_refs") or {}
    r, t, e, it = res.call.receipt, res.timing, res.entry, res.item
    print("VALID")
    print(f"  audit:     {commit['audit_id']}   signer {commit['public_key']}"
          + ("" if args.pubkey else "  (NOT pinned; pass --pubkey)"))
    print(f"  item:      {it['id']} ({it['category']}) is in the test set committed {commit['created_at']}"
          + (f"  [{refs['testset_commit']}]" if refs.get("testset_commit") else ""))
    print(f"  call:      provider {e['provider']}, sample {e['sample']}, attempt {e['attempt']}, status {e['status']}; "
          f"sealed {seal['sealed_at']}" + (f"  [{refs['audit_seal']}]" if refs.get("audit_seal") else ""))
    usage = r.usage or {}
    print(f"  response:  finish_reason={r.finish_reason}, {len(res.call.text)} chars, "
          f"billed {usage.get('completion_tokens', '?')} completion tokens")
    if t and t["first_ms"] is not None:
        print(f"  timing:    first piece {t['first_ms'] / 1000:.2f}s, last {t['last_ms'] / 1000:.2f}s, "
              f"longest stall {t['max_gap_ms'] / 1000:.2f}s (after piece {t['max_gap_after_piece']})")
    if res.grade:
        print(f"  re-graded: ok={res.grade['ok']} ({res.grade['detail']})")
    for w in res.warnings:
        print(f"  note:      {w}")
    if args.show:
        print("\n--- prompt ---")
        for m in it["messages"]:
            print(f"[{m.get('role')}] {str(m.get('content'))[:2000]}")
        print("--- response ---")
        print(res.call.text[:20000])
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="stc", description="Committed LLM token streams")
    sub = p.add_subparsers(dest="cmd", required=True)

    k = sub.add_parser("keygen", help="generate an Ed25519 receipt-signing key")
    k.add_argument("--out", default="stc_key.pem")
    k.set_defaults(fn=cmd_keygen)

    s = sub.add_parser("serve", help="run the committing proxy")
    s.add_argument("--upstream-base-url", default=os.environ.get("STC_UPSTREAM_BASE_URL", "https://api.openai.com/v1"))
    s.add_argument("--upstream-api-key", default=os.environ.get("STC_UPSTREAM_API_KEY") or os.environ.get("OPENAI_API_KEY"))
    s.add_argument("--proxy-api-key", default=os.environ.get("STC_PROXY_API_KEY"))
    s.add_argument("--key", default="stc_key.pem")
    s.add_argument("--db", default="stc.db")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8080)
    s.set_defaults(fn=cmd_serve)

    m = sub.add_parser("mock-upstream", help="run a fake OpenAI-compatible upstream")
    m.add_argument("--host", default="127.0.0.1")
    m.add_argument("--port", type=int, default=9000)
    m.add_argument("--delay", type=float, default=0.03, help="seconds between streamed pieces")
    m.set_defaults(fn=cmd_mock_upstream)

    def proxy_args(sp):
        sp.add_argument("--proxy", default="http://127.0.0.1:8080")
        sp.add_argument("--proxy-api-key", default=os.environ.get("STC_PROXY_API_KEY"))

    lv = sub.add_parser("leaves", help="list a call's leaves (owner view) to pick what to open")
    lv.add_argument("--id", required=True, help="stream_id from the receipt")
    proxy_args(lv)
    lv.set_defaults(fn=cmd_leaves)

    o = sub.add_parser("open", help="fetch an opening (union of selectors; default: whole response)")
    o.add_argument("--id", required=True, help="stream_id from the receipt")
    o.add_argument("--start", type=int)
    o.add_argument("--end", type=int)
    o.add_argument("--chars", help="character span 'a:b' of the model's text")
    o.add_argument("--indices", help="comma-separated leaf indices, e.g. 2,17,18")
    o.add_argument("--kinds", help="comma-separated kinds, e.g. tool_call,reasoning")
    o.add_argument("--include-request", action="store_true", help="also open every request leaf")
    o.add_argument("--out")
    proxy_args(o)
    o.set_defaults(fn=cmd_open)

    r = sub.add_parser("run", help="fetch all receipts of an agent run")
    r.add_argument("run_id")
    r.add_argument("--out")
    proxy_args(r)
    r.set_defaults(fn=cmd_run)

    v = sub.add_parser("verify", help="verify an opening file offline")
    v.add_argument("opening")
    v.add_argument("--pubkey", help="require this signer (hex Ed25519 public key)")
    v.set_defaults(fn=cmd_verify)

    vr = sub.add_parser("verify-run", help="verify a run file offline (signatures + hash links)")
    vr.add_argument("run")
    vr.add_argument("--pubkey", help="require this signer (hex Ed25519 public key)")
    vr.set_defaults(fn=cmd_verify_run)

    au = sub.add_parser("audit", help="committed LLM audits (see stc/audit.py)")
    asub = au.add_subparsers(dest="audit_cmd", required=True)
    a = asub.add_parser("init", help="create an audit directory with templates and a signing key")
    a.add_argument("dir")
    a.set_defaults(fn=cmd_audit_init)
    a = asub.add_parser("check", help="preflight: one tiny request per provider (records nothing)")
    a.add_argument("dir")
    a.add_argument("--providers", help="comma-separated labels to check (default: all)")
    a.set_defaults(fn=cmd_audit_check)
    a = asub.add_parser("commit-testset", help="T0: commit hidden items, grading code, config and providers")
    a.add_argument("dir")
    a.add_argument("--force", action="store_true", help="recommit (only if the old commitment was never published)")
    a.set_defaults(fn=cmd_audit_commit)
    a = asub.add_parser("run", help="T1: call every provider on every item (resumable)")
    a.add_argument("dir")
    a.add_argument("--providers", help="comma-separated labels to run (default: all)")
    a.add_argument("-v", "--verbose", action="store_true", help="print each call's status")
    a.set_defaults(fn=cmd_audit_run)
    a = asub.add_parser("seal", help="T2: seal every recorded call before looking at results")
    a.add_argument("dir")
    a.set_defaults(fn=cmd_audit_seal)
    a = asub.add_parser("grade", help="T3: grade with the committed grading code (only after sealing)")
    a.add_argument("dir")
    a.set_defaults(fn=cmd_audit_grade)
    a = asub.add_parser("challenge", help="T4: reveal one item for one provider, with proofs")
    a.add_argument("dir")
    a.add_argument("--item", required=True)
    a.add_argument("--provider", required=True, help="provider label")
    a.add_argument("--sample", type=int, default=0)
    a.add_argument("--attempt", type=int)
    a.add_argument("--anonymize", action="store_true", help="redact provider-identifying metadata")
    a.add_argument("--out")
    a.set_defaults(fn=cmd_audit_challenge)

    vc = sub.add_parser("verify-challenge", help="verify an audit challenge file offline")
    vc.add_argument("challenge")
    vc.add_argument("--pubkey", help="require this auditor key (hex Ed25519 public key)")
    vc.add_argument("--show", action="store_true", help="also print the revealed prompt and response")
    vc.set_defaults(fn=cmd_verify_challenge)

    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
