import asyncio
import json
import re
from collections import Counter

import httpx
import pytest
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, StreamingResponse

from stc.audit import (
    AuditError,
    commit_testset,
    grade_audit,
    init_audit,
    make_challenge,
    run_audit,
    seal_audit,
    verify_challenge,
)
from stc.receipt import generate_key, public_key_hex

TOOLS = [{"type": "function", "function": {"name": "get_weather", "parameters": {
    "type": "object", "properties": {"city": {"type": "string"}, "unit": {"type": "string"}}}}}]
ITEMS = [
    {"id": "math-1", "category": "math", "messages": [{"role": "user", "content": "What is 6*7? Number only."}],
     "grader": {"type": "exact", "answer": "42"}},
    {"id": "math-2", "category": "math", "messages": [{"role": "user", "content": "What is 12*12? Number only."}],
     "grader": {"type": "exact", "answer": "144"}},
    {"id": "tool-1", "category": "tool_call", "tools": TOOLS,
     "messages": [{"role": "user", "content": "Weather in Bandung in celsius?"}],
     "grader": {"type": "tool_call", "name": "get_weather", "args": {"city": "Bandung", "unit": "celsius"}}},
    {"id": "long-1", "category": "long_output", "params": {"max_tokens": 4000},
     "messages": [{"role": "user", "content": "Write 1 to 60, one per line as '<n>. ok'."}],
     "grader": {"type": "long_output", "line_pattern": r"^\d+\. ok$", "expect": 60}},
    {"id": "needle-1", "category": "long_context",
     "messages": [{"role": "user", "content": "filler " * 50 + "The code is MANGGIS-42. " + "filler " * 50 + "Code?"}],
     "grader": {"type": "needle", "answer": "MANGGIS-42"}},
    {"id": "ref-1", "category": "reference", "messages": [{"role": "user", "content": "Define a Merkle tree."}],
     "grader": {"type": "reference", "min_similarity": 0.8}},
]
CORRECT = {
    "What is 6*7": "The answer is 42",
    "What is 12*12": "144",
    "Write 1 to 60": "\n".join(f"{n}. ok" for n in range(1, 61)),
    "The code is": "The code is MANGGIS-42.",
    "Define a Merkle": "A Merkle tree is a hash tree where each parent hashes its children.",
}


def answer(body: dict) -> str | dict:
    if body.get("tools"):
        return {"name": "get_weather", "arguments": json.dumps({"city": "Bandung", "unit": "celsius"})}
    prompt = body["messages"][-1]["content"]
    for k, v in CORRECT.items():
        if k in prompt:
            return v
    return "I don't know."


def make_provider(*, wrong=False, truncate_at=None, usage_mult=1.0, fail_first=0, die=False, delay=0.0,
                  fingerprint_switch=False, served_by="prov-x", unauthorized=False):
    """A mock OpenAI-compatible upstream with configurable misbehavior."""
    app = FastAPI()
    state = {"calls": 0}

    @app.post("/v1/chat/completions")
    async def chat(request: Request):
        body = await request.json()
        state["calls"] += 1
        if state["calls"] <= fail_first:
            return JSONResponse({"error": {"message": "rate limited"}}, status_code=429, headers={"retry-after": "0"})
        if unauthorized:
            return JSONResponse({"error": {"message": "User not found.", "code": 401}}, status_code=401)
        ans = answer(body)
        if wrong and isinstance(ans, str):
            ans = re.sub(r"\d+", lambda m: str(int(m.group()) + 1), ans)
            if "Merkle" in ans:
                ans = "Sorry, I am not sure about that one."
        finish = "tool_calls" if isinstance(ans, dict) else "stop"
        pieces = re.findall(r"\S+\s*", ans) if isinstance(ans, str) else []
        if truncate_at is not None and len(pieces) > truncate_at:
            pieces, finish = pieces[:truncate_at], "length"
        n_tokens = int((len(pieces) or 4) * usage_mult)

        def chunk(extra: dict, delta: dict, fin=None) -> str:
            return "data: " + json.dumps({"id": "gen-1", "object": "chat.completion.chunk", "created": 1,
                                          "model": "kimi-k2", **extra,
                                          "choices": [{"index": 0, "delta": delta, "finish_reason": fin}]}) + "\n\n"

        async def gen():
            top = {"provider": served_by, "system_fingerprint": "fp_a"}
            if delay:
                await asyncio.sleep(delay)
            yield chunk(top, {"role": "assistant", "content": ""})
            if isinstance(ans, dict):
                yield chunk(top, {"tool_calls": [{"index": 0, "id": "call_1", "type": "function",
                                                  "function": {"name": ans["name"], "arguments": ""}}]})
                yield chunk(top, {"tool_calls": [{"index": 0, "function": {"arguments": ans["arguments"]}}]})
            for i, p in enumerate(pieces):
                if fingerprint_switch and i == len(pieces) // 2:
                    top = {**top, "system_fingerprint": "fp_b"}
                yield chunk(top, {"content": p})
                if die and i == len(pieces) // 2:
                    return
            yield chunk(top, {}, finish)
            yield "data: " + json.dumps({"id": "gen-1", "object": "chat.completion.chunk", "created": 1,
                                         "model": "kimi-k2", "choices": [],
                                         "usage": {"prompt_tokens": 10, "completion_tokens": n_tokens,
                                                   "total_tokens": 10 + n_tokens}}) + "\n\n"
            yield "data: [DONE]\n\n"

        return StreamingResponse(gen(), media_type="text/event-stream")

    return app, state


PROVIDERS = {
    "baseline": dict(),
    "A": dict(served_by="prov-a"),                                   # honest
    "B": dict(served_by="prov-b", truncate_at=20, usage_mult=3.0),   # truncates long answers, overbills
    "C": dict(served_by="prov-c", wrong=True),                       # weaker model
}


def setup_audit(tmp_path, providers=PROVIDERS, items=ITEMS, samples=1):
    ad = init_audit(tmp_path / "audit")
    ad.config.write_text(json.dumps({"audit_id": "test-audit", "samples": samples,
                                     "params": {"temperature": 0}, "max_attempts": 3, "timeout_s": 30}))
    provs = []
    for lbl in providers:
        p = {"label": lbl, "name": f"name-{lbl}", "base_url": f"http://{lbl.lower()}.mock/v1", "model": "kimi-k2"}
        if lbl == "baseline":
            p["baseline"] = True
        else:
            p["extra_body"] = {"provider": {"only": [f"slug-{lbl.lower()}"], "allow_fallbacks": False}}
        provs.append(p)
    ad.providers.write_text(json.dumps(provs))
    ad.testset.write_text("\n".join(json.dumps(i) for i in items) + "\n")
    apps = {lbl: make_provider(**kw) for lbl, kw in providers.items()}
    transports = {lbl: httpx.ASGITransport(app=app) for lbl, (app, _) in apps.items()}
    return ad, transports, apps


async def full_run(tmp_path, **kw):
    ad, transports, apps = setup_audit(tmp_path, **kw)
    commit_testset(ad.root)
    await run_audit(ad.root, transports=transports)
    seal_audit(ad.root)
    return ad, transports, apps


async def test_full_pipeline_grades_and_flags(tmp_path):
    ad, _, _ = await full_run(tmp_path)
    res = grade_audit(ad.root)
    s = res["summary"]
    assert s["baseline"]["accuracy"] == 1.0 and s["A"]["accuracy"] == 1.0
    assert s["B"]["truncation_rate"] > 0 and s["B"]["billing_vs_baseline_p50"] >= 2.5
    assert s["A"]["billing_vs_baseline_p50"] == pytest.approx(1.0)
    assert s["C"]["accuracy"] < 0.6 and s["C"]["by_category"]["math"] == 0.0
    assert s["C"]["by_category"]["reference"] == 0.0 and s["A"]["by_category"]["reference"] == 1.0
    flagged = {(f["provider"], f["item_id"]) for f in res["flagged"]}
    assert ("B", "long-1") in flagged and ("C", "math-1") in flagged and not any(p == "A" for p, _ in flagged)
    report = (ad.results / "report.md").read_text()
    assert "Billing vs baseline" in report and res["audit_root"] in report
    assert (ad.results / "calls.jsonl").exists()


async def test_guards_against_peeking_and_rewriting(tmp_path):
    ad, transports, _ = setup_audit(tmp_path)
    with pytest.raises(AuditError, match="commit-testset"):
        await run_audit(ad.root, transports=transports)
    commit_testset(ad.root)
    with pytest.raises(AuditError, match="already committed"):
        commit_testset(ad.root)
    with pytest.raises(AuditError, match="not sealed"):
        grade_audit(ad.root)
    # changing the test set after committing is refused
    original = ad.testset.read_text()
    ad.testset.write_text(original.replace("6*7", "6*8"))
    with pytest.raises(AuditError, match="test items"):
        await run_audit(ad.root, transports=transports)
    ad.testset.write_text(original)
    cfg = json.loads(ad.config.read_text())
    ad.config.write_text(json.dumps({**cfg, "params": {"temperature": 1.0}}))
    with pytest.raises(AuditError, match="config"):
        await run_audit(ad.root, transports=transports)
    ad.config.write_text(json.dumps(cfg))
    await run_audit(ad.root, transports=transports)
    with pytest.raises(AuditError, match="calls were already made"):
        commit_testset(ad.root, force=True)
    seal_audit(ad.root)
    with pytest.raises(AuditError, match="already sealed"):
        seal_audit(ad.root)
    with pytest.raises(AuditError, match="sealed"):
        await run_audit(ad.root, transports=transports)
    # tampering with the private manifest after sealing is caught before grading
    lines = ad.manifest.read_text().splitlines()
    ad.manifest.write_text("\n".join(lines[:-1]) + "\n")
    with pytest.raises(AuditError, match="does not match"):
        grade_audit(ad.root)


async def test_run_is_resumable(tmp_path):
    ad, transports, apps = setup_audit(tmp_path)
    commit_testset(ad.root)
    first = await run_audit(ad.root, transports=transports)
    assert first.calls == len(PROVIDERS) * len(ITEMS)
    again = await run_audit(ad.root, transports=transports)
    assert again.calls == 0


async def test_challenge_verifies_and_shows_truncation_and_billing(tmp_path):
    ad, _, _ = await full_run(tmp_path)
    grade_audit(ad.root)
    pub = public_key_hex(ad.key().public_key())
    ch = make_challenge(ad.root, "long-1", "B")
    res = verify_challenge(json.loads(json.dumps(ch)), trusted_public_key=pub)
    assert res.ok, res.errors
    assert res.item["id"] == "long-1" and res.entry["provider"] == "B"
    assert res.call.receipt.finish_reason == "length"
    assert res.call.receipt.usage["completion_tokens"] == 60  # 20 pieces billed as 60
    assert res.grade["ok"] is False and res.grade["truncated"]
    assert res.timing["pieces"] >= 20
    # the other items stay hidden
    text = json.dumps(ch)
    assert "MANGGIS" not in text and "12*12" not in text


async def test_anonymized_challenge_hides_provider_but_not_output(tmp_path):
    ad, _, _ = await full_run(tmp_path)
    pub = public_key_hex(ad.key().public_key())
    plain = json.dumps(make_challenge(ad.root, "math-1", "C"))
    assert "slug-c" in plain and "prov-c" in plain  # request params and provider field reveal it
    ch = make_challenge(ad.root, "math-1", "C", anonymize=True)
    text = json.dumps(ch)
    assert "slug-c" not in text and "prov-c" not in text and "name-C" not in text
    res = verify_challenge(ch, trusted_public_key=pub)
    assert res.ok, res.errors
    assert {r["kind"] for r in res.call.redacted} <= {"request_meta", "extra"}
    assert res.call.text and res.grade["ok"] is False  # the wrong answer is still fully shown
    assert any("redacted" in w for w in res.warnings)


@pytest.mark.parametrize("tamper", [
    lambda ch: ch["item"].__setitem__("payload", ch["item"]["payload"].replace("6*7", "6*8")),
    lambda ch: ch["entry"].__setitem__("payload", ch["entry"]["payload"].replace('"C"', '"A"')),
    lambda ch: ch["audit_seal"].__setitem__("audit_root", "00" * 32),
    lambda ch: ch["testset_commit"].__setitem__("n_items", 99),
    lambda ch: next(l for l in ch["call"]["leaves"] if l["kind"] == "content").__setitem__("payload", "42"),
    lambda ch: next(l for l in ch["call"]["leaves"] if l["kind"] == "content").__setitem__("t_ms", 1),
    lambda ch: ch["call"]["leaves"].pop(),
])
async def test_challenge_tampering_detected(tmp_path, tamper):
    ad, _, _ = await full_run(tmp_path)
    ch = make_challenge(ad.root, "math-1", "C")
    tamper(ch)
    assert not verify_challenge(ch).ok


async def test_challenge_cannot_pair_item_with_another_items_call(tmp_path):
    ad, _, _ = await full_run(tmp_path)
    a = make_challenge(ad.root, "math-1", "A")
    b = make_challenge(ad.root, "math-2", "A")
    franken = {**a, "call": b["call"]}
    assert not verify_challenge(franken).ok
    franken = {**a, "call": b["call"], "entry": b["entry"]}
    assert not verify_challenge(franken).ok


async def test_challenge_rejects_redacted_model_output(tmp_path):
    from stc.opening import make_opening
    from stc.store import Store

    ad, _, _ = await full_run(tmp_path)
    ch = make_challenge(ad.root, "math-1", "C")
    stored = Store(str(ad.store_path)).get(ch["call"]["receipt"]["stream_id"])
    content = [i for i, (k, _) in enumerate(stored.leaves) if k == "content"]
    ch["call"] = make_opening(stored.receipt, stored.seed, stored.leaves, range(stored.receipt.n_leaves),
                              stored.times, redact=content)
    res = verify_challenge(ch)
    assert not res.ok and any("redacts model output" in e for e in res.errors)


async def test_wrong_auditor_key_rejected(tmp_path):
    ad, _, _ = await full_run(tmp_path)
    ch = make_challenge(ad.root, "math-1", "A")
    assert not verify_challenge(ch, trusted_public_key=public_key_hex(generate_key().public_key())).ok


async def test_retries_are_recorded_and_sealed(tmp_path):
    ad, transports, apps = setup_audit(tmp_path, providers={"baseline": {}, "F": dict(fail_first=1)})
    commit_testset(ad.root)
    await run_audit(ad.root, transports=transports)
    entries = [e for e in ad.manifest_entries() if e["provider"] == "F"]
    assert len(entries) == len(ITEMS) + 1  # one extra attempt for the first call
    assert any(e["status"] == "http_error" and e["retryable"] for e in entries)
    seal = seal_audit(ad.root)
    assert seal["status_counts"]["F"]["http_error"] == 1
    failed = next(e for e in entries if e["status"] == "http_error")
    res = verify_challenge(make_challenge(ad.root, failed["item_id"], "F", attempt=0))
    assert res.ok and res.entry["status"] == "http_error"
    assert any("http_error" in leaf["payload"] for leaf in res.call.leaves if leaf["kind"] == "extra")


async def test_dying_stream_is_incomplete_not_retried(tmp_path):
    ad, transports, _ = setup_audit(tmp_path, providers={"baseline": {}, "D": dict(die=True)})
    commit_testset(ad.root)
    await run_audit(ad.root, transports=transports)
    d = [e for e in ad.manifest_entries() if e["provider"] == "D"]
    assert len(d) == len(ITEMS)
    assert any(e["status"] == "incomplete" for e in d)
    seal_audit(ad.root)
    assert grade_audit(ad.root)["summary"]["D"]["error_rate"] > 0


async def test_timing_and_fingerprint_switch_are_committed(tmp_path):
    ad, transports, _ = setup_audit(tmp_path, providers={"baseline": {}, "S": dict(delay=0.25, fingerprint_switch=True)})
    commit_testset(ad.root)
    await run_audit(ad.root, transports=transports)
    seal_audit(ad.root)
    res = verify_challenge(make_challenge(ad.root, "long-1", "S"))
    assert res.ok
    assert res.timing["first_ms"] >= 240
    fps = [json.loads(l["payload"])["value"] for l in res.call.leaves
           if l["kind"] == "extra" and json.loads(l["payload"])["field"] == "system_fingerprint"]
    assert fps == ["fp_a", "fp_b"]  # committed once, then again where it changed
    provs = [json.loads(l["payload"])["value"] for l in res.call.leaves
             if l["kind"] == "extra" and json.loads(l["payload"])["field"] == "provider"]
    assert provs == ["prov-x"]  # not repeated on every chunk
    assert res.call.receipt.model == "kimi-k2"  # requested model, not upstream's label


async def test_missing_api_key_env_is_reported_before_any_call(tmp_path, monkeypatch):
    ad, _, apps = setup_audit(tmp_path)
    provs = json.loads(ad.providers.read_text())
    provs[1]["api_key_env"] = "STC_TEST_MISSING_KEY"
    ad.providers.write_text(json.dumps(provs))
    monkeypatch.delenv("STC_TEST_MISSING_KEY", raising=False)
    commit_testset(ad.root)
    with pytest.raises(AuditError, match="STC_TEST_MISSING_KEY"):
        await run_audit(ad.root)
    assert all(state["calls"] == 0 for _, state in apps.values())


def test_init_templates_are_valid(tmp_path):
    ad = init_audit(tmp_path / "a")
    assert ad.load_items() and len(ad.load_providers()) >= 2 and ad.load_config()["audit_id"]
    assert "testset.jsonl" in (ad.root / ".gitignore").read_text()
    commit_testset(ad.root)
    doc = json.loads(ad.testset_commit.read_text())
    assert doc["n_items"] == 5 and doc["baseline_label"] == "baseline"
    assert "kimi" not in json.dumps(doc["providers_commitment"])  # only a salted hash of the provider list



# ---- rate limits, retries, preflight ------------------------------------------------------

from stc.audit import RateLimiter, check_providers, error_message, rate_group, retry_after_s  # noqa: E402


async def test_rate_limiter_sliding_window_and_block():
    now = [0.0]
    slept = []

    async def fake_sleep(d):
        slept.append(d)
        now[0] += d

    lim = RateLimiter(3, clock=lambda: now[0], sleep=fake_sleep)
    for _ in range(3):
        await lim.acquire()
    assert now[0] == 0.0
    await lim.acquire()  # 4th in the same minute waits for the oldest to age out
    assert now[0] >= 60.0
    lim.block_for(30)
    t = now[0]
    await lim.acquire()
    assert now[0] >= t + 30


def test_retry_after_parsing():
    import time as _t
    assert retry_after_s({"retry-after": "7"}, "") == 7.0
    assert retry_after_s({"retry-after": "9999"}, "") == 120.0  # capped
    reset_ms = str(int((_t.time() + 12) * 1000))
    assert 10 <= retry_after_s({"x-ratelimit-reset": reset_ms}, "") <= 12.5
    body = json.dumps({"error": {"message": "x", "metadata": {"headers": {"X-RateLimit-Reset": reset_ms}}}})
    assert 10 <= retry_after_s({}, body) <= 12.5  # OpenRouter echoes headers in the body
    assert retry_after_s({}, "not json") is None
    assert error_message('{"error":{"message":"User not found.","code":401}}') == "User not found."


def test_rate_group_defaults():
    assert rate_group({"api_key_env": "OPENROUTER_API_KEY", "base_url": "https://openrouter.ai/api/v1"}) == "OPENROUTER_API_KEY"
    assert rate_group({"base_url": "https://openrouter.ai/api/v1"}) == "openrouter.ai"
    assert rate_group({"rate_group": "or", "api_key_env": "X", "base_url": "http://a"}) == "or"


async def test_shared_rate_group_paces_all_members(tmp_path, monkeypatch):
    ad, transports, _ = setup_audit(tmp_path, providers={"baseline": {}, "A": {}, "B": {}})
    provs = json.loads(ad.providers.read_text())
    for pr in provs[1:]:
        pr["api_key_env"] = "SHARED_TEST_KEY"
    ad.providers.write_text(json.dumps(provs))
    cfg = json.loads(ad.config.read_text())
    ad.config.write_text(json.dumps({**cfg, "requests_per_minute": {"SHARED_TEST_KEY": 1000}}))
    monkeypatch.setenv("SHARED_TEST_KEY", "k")
    acquired = Counter()
    orig = RateLimiter.acquire

    async def counting(self):
        acquired[id(self)] += 1
        await orig(self)

    monkeypatch.setattr(RateLimiter, "acquire", counting)
    commit_testset(ad.root)
    await run_audit(ad.root, transports=transports)
    assert list(acquired.values()) == [2 * len(ITEMS)]  # one limiter, shared by A and B, not the baseline


async def test_429_uses_hint_and_shows_message(tmp_path):
    ad, transports, _ = setup_audit(tmp_path, providers={"baseline": {}, "F": dict(fail_first=2)})
    commit_testset(ad.root)
    lines = []
    t = asyncio.get_running_loop().time()
    await run_audit(ad.root, transports=transports, on_progress=lines.append)
    assert asyncio.get_running_loop().time() - t < 5  # Retry-After: 0 honored instead of 5s+ backoff
    errs = [ln for ln in lines if "http_error" in ln]
    assert errs and all("429 rate limited" in ln for ln in errs) and "retrying in 0s" in errs[0]
    entries = [e for e in ad.manifest_entries() if e["status"] == "http_error"]
    assert all(e["http_status"] == 429 for e in entries)


async def test_check_providers_reports_each(tmp_path, monkeypatch):
    ad, transports, _ = setup_audit(tmp_path, providers={"baseline": {}, "A": {}, "X": dict(unauthorized=True)})
    provs = json.loads(ad.providers.read_text())
    provs[1]["api_key_env"] = provs[2]["api_key_env"] = "SHARED_TEST_KEY"
    provs.append({"label": "M", "base_url": "http://m.mock/v1", "model": "kimi-k2", "api_key_env": "STC_NOPE_KEY"})
    ad.providers.write_text(json.dumps(provs))
    monkeypatch.setenv("SHARED_TEST_KEY", "k")
    monkeypatch.delenv("STC_NOPE_KEY", raising=False)
    res = {r["provider"]: r for r in await check_providers(ad.root, transports=transports)}
    assert res["baseline"]["ok"] and res["A"]["ok"] and res["A"]["served_by"] == "prov-x"
    assert not res["X"]["ok"] and res["X"]["status"] == 401 and "User not found" in res["X"]["detail"]
    assert not res["M"]["ok"] and "STC_NOPE_KEY" in res["M"]["detail"]
    assert "requests_per_minute" in res["A"].get("warning", "")
    assert not ad.testset_commit.exists() and not ad.manifest.exists()  # nothing recorded


def test_bad_rate_config_rejected(tmp_path):
    ad, _, _ = setup_audit(tmp_path)
    cfg = json.loads(ad.config.read_text())
    ad.config.write_text(json.dumps({**cfg, "requests_per_minute": {"OPENROUTER_API_KEY": 0}}))
    with pytest.raises(AuditError, match="requests_per_minute"):
        commit_testset(ad.root)
