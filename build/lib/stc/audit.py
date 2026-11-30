"""Committed LLM audits: test several providers serving the same model, and make
the results impossible to quietly fake.

The order of operations is what makes an audit credible:

    T0  commit-testset  hidden test items + grading code + config + provider list -> signed
                        public/testset_commit.json (publish it: cosign + ots)
    T1  run             every call goes through StreamSession: request + streamed response,
                        each piece timestamped, receipt signed by the auditor key
    T2  seal            Merkle root over every (provider, item, sample, attempt) -> receipt hash
                        -> signed public/audit_seal.json (publish it before looking at results)
    T3  grade           only after sealing; uses the hash-committed grading code
    T4  challenge       reveal one item for one provider (prompt, full response, timing,
                        billing) with proofs back to both published roots; everything else
                        stays hidden

Layout of an audit directory (`stc audit init DIR` creates it):

    config.json         audit_id, samples, sampling params, retries          (committed, public)
    providers.json      label, base_url, model, api_key_env, extra_body ...  (committed, salted)
    testset.jsonl       hidden test items, see stc/graders.py                (committed, PRIVATE)
    auditor_key.pem     Ed25519 signing key                                  (PRIVATE)
    secrets/            salts and seeds                                      (PRIVATE)
    runs/               store.db (transcripts) + manifest.jsonl              (PRIVATE)
    public/             testset_commit.json, audit_seal.json, log_refs.json  (publish)
    results/            report.md, results.json, calls.jsonl                 (after grading)
    challenges/         one JSON file per revealed item                      (publish on demand)
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import random
import secrets as _secrets
import statistics
import time
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from . import __version__, graders
from .hashing import AUDIT_ENTRY, AUDIT_ITEM, decode_text, derive_salt, encode_text, leaf_hash
from .opening import VerificationResult, assemble, make_opening, verify_opening
from .receipt import canonical_json, generate_key, load_key, public_key_hex, receipt_hash, save_key
from .session import StreamSession, iter_sse
from .store import Store
from .tree import inclusion_paths, merkle_root, verify_inclusion

AUDIT_VERSION = "stc-audit/1"
CHALLENGE_VERSION = "stc-challenge/1"
RETRYABLE_STATUS = {408, 409, 425, 429, 500, 502, 503, 504}
# Pieces that can reveal which provider served a call; an anonymized challenge redacts them.
IDENTITY_FIELDS = {"provider", "model", "id", "system_fingerprint"}
REDACTABLE_KINDS = {"request_meta", "extra"}
MAX_RETRY_WAIT_S = 120.0


class RateLimiter:
    """Sliding-window requests-per-minute limit, shared by every provider in one rate group
    (by default: providers using the same API key, e.g. all OpenRouter-routed entries).

    A 429 from any member pauses the whole group (`block_for`), since the limit is per account.
    """

    def __init__(self, rpm: float, clock: Callable[[], float] = time.monotonic, sleep=asyncio.sleep) -> None:
        if rpm <= 0:
            raise ValueError("requests per minute must be positive")
        self.rpm = rpm
        self._times: deque[float] = deque()
        self._lock = asyncio.Lock()
        self._blocked_until = 0.0
        self._clock, self._sleep = clock, sleep

    def block_for(self, seconds: float) -> None:
        self._blocked_until = max(self._blocked_until, self._clock() + max(0.0, seconds))

    async def acquire(self) -> None:
        async with self._lock:
            while True:
                now = self._clock()
                if now < self._blocked_until:
                    await self._sleep(self._blocked_until - now)
                    continue
                while self._times and now - self._times[0] >= 60.0:
                    self._times.popleft()
                if len(self._times) < self.rpm:
                    self._times.append(now)
                    return
                await self._sleep(60.0 - (now - self._times[0]) + 0.05)


def rate_group(p: dict) -> str:
    """Which shared limit a provider counts against: explicit `rate_group`, else its API key variable, else its host."""
    return p.get("rate_group") or p.get("api_key_env") or httpx.URL(p["base_url"]).host


def retry_after_s(headers: Any, body: str) -> float | None:
    """Wait hint from Retry-After / X-RateLimit-Reset headers (OpenRouter also echoes them in the error body)."""
    sources = [headers]
    try:
        meta = (json.loads(body).get("error") or {}).get("metadata") or {}
        if isinstance(meta.get("headers"), dict):
            sources.append({k.lower(): v for k, v in meta["headers"].items()})
    except (ValueError, AttributeError):
        pass
    for h in sources:
        try:
            ra = h.get("retry-after")
            if ra is not None:
                return min(MAX_RETRY_WAIT_S, max(0.0, float(ra)))
            reset = h.get("x-ratelimit-reset")
            if reset is not None:
                v, now = float(reset), time.time()
                v = v / 1000 - now if v > 1e12 else (v - now if v > 1e9 else v)
                return min(MAX_RETRY_WAIT_S, max(0.0, v))
        except (TypeError, ValueError):
            continue
    return None


def error_message(body: str) -> str:
    try:
        err = json.loads(body).get("error")
        msg = err.get("message") if isinstance(err, dict) else err
        return str(msg or body)[:160]
    except (ValueError, AttributeError):
        return body[:160]


class AuditError(Exception):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


# ---- signed documents ---------------------------------------------------------

def sign_doc(doc: dict, key: Ed25519PrivateKey) -> dict:
    d = {k: v for k, v in doc.items() if k != "signature"}
    d["public_key"] = public_key_hex(key.public_key())
    d["signature"] = key.sign(canonical_json(d)).hex()
    return d


def verify_doc(doc: dict, trusted_public_key: str | None = None) -> bool:
    try:
        pk = doc["public_key"]
        if trusted_public_key is not None and pk.lower() != trusted_public_key.lower():
            return False
        body = {k: v for k, v in doc.items() if k != "signature"}
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pk)).verify(bytes.fromhex(doc["signature"]), canonical_json(body))
        return True
    except (KeyError, ValueError, TypeError, InvalidSignature):
        return False


def doc_hash(doc: dict) -> str:
    return _sha256(b"stc-audit-doc" + canonical_json(doc))


def grader_code_sha256() -> str:
    return _sha256(Path(graders.__file__).read_bytes())


# ---- audit directory --------------------------------------------------------------

class AuditDir:
    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)
        self.config = self.root / "config.json"
        self.providers = self.root / "providers.json"
        self.testset = self.root / "testset.jsonl"
        self.key_path = self.root / "auditor_key.pem"
        self.secrets = self.root / "secrets"
        self.public = self.root / "public"
        self.runs = self.root / "runs"
        self.results = self.root / "results"
        self.challenges = self.root / "challenges"
        self.testset_commit = self.public / "testset_commit.json"
        self.audit_seal = self.public / "audit_seal.json"
        self.log_refs = self.public / "log_refs.json"
        self.store_path = self.runs / "store.db"
        self.manifest = self.runs / "manifest.jsonl"

    def secret(self, name: str) -> bytes:
        self.secrets.mkdir(parents=True, exist_ok=True)
        p = self.secrets / name
        if not p.exists():
            p.write_bytes(_secrets.token_bytes(32))
            p.chmod(0o600)
        return p.read_bytes()

    def key(self) -> Ed25519PrivateKey:
        if not self.key_path.exists():
            raise AuditError(f"no auditor key at {self.key_path} (run `stc audit init`)")
        return load_key(self.key_path)

    def load_config(self) -> dict:
        cfg = json.loads(self.config.read_text())
        for k in ("audit_id",):
            if not cfg.get(k):
                raise AuditError(f"config.json needs {k!r}")
        cfg.setdefault("samples", 1)
        cfg.setdefault("params", {})
        cfg.setdefault("max_attempts", 3)
        cfg.setdefault("timeout_s", 600)
        rpm = cfg.setdefault("requests_per_minute", {})
        if not isinstance(rpm, dict) or not all(isinstance(v, (int, float)) and v > 0 for v in rpm.values()):
            raise AuditError('config "requests_per_minute" must map a rate group (e.g. "OPENROUTER_API_KEY") to a '
                             "positive number")
        return cfg

    def load_providers(self) -> list[dict]:
        provs = json.loads(self.providers.read_text())
        if isinstance(provs, dict):
            provs = provs.get("providers", [])
        labels = [p.get("label") for p in provs]
        if len(provs) < 2:
            raise AuditError("providers.json needs at least two providers (a baseline and one to compare)")
        if len(set(labels)) != len(labels) or not all(labels):
            raise AuditError("every provider needs a unique 'label'")
        for p in provs:
            for k in ("base_url", "model"):
                if not p.get(k):
                    raise AuditError(f"provider {p['label']!r} needs {k!r}")
        if sum(1 for p in provs if p.get("baseline")) > 1:
            raise AuditError("at most one provider can be the baseline")
        return provs

    def load_items(self) -> list[dict]:
        items = [json.loads(line) for line in self.testset.read_text().splitlines() if line.strip()]
        if not items:
            raise AuditError("testset.jsonl is empty")
        ids = [it.get("id") for it in items]
        if len(set(ids)) != len(ids):
            raise AuditError("item ids must be unique")
        problems = {it.get("id"): errs for it in items if (errs := graders.validate_item(it))}
        if problems:
            raise AuditError(f"invalid items: {problems}")
        return items

    def manifest_entries(self) -> list[dict]:
        if not self.manifest.exists():
            return []
        return [json.loads(line) for line in self.manifest.read_text().splitlines() if line.strip()]


def baseline_label(providers: list[dict]) -> str:
    for p in providers:
        if p.get("baseline"):
            return p["label"]
    return providers[0]["label"]


def _providers_public(providers: list[dict]) -> list[dict]:
    """What the provider commitment covers: identity and routing, never keys or headers."""
    return [{k: p.get(k) for k in ("label", "name", "base_url", "model", "extra_body", "baseline")} for p in providers]


def _item_hashes(seed: bytes, items: list[dict]) -> list[bytes]:
    return [leaf_hash(i, derive_salt(seed, i), AUDIT_ITEM, canonical_json(it)) for i, it in enumerate(items)]


def _sorted_entries(entries: list[dict], providers: list[dict]) -> list[dict]:
    order = {p["label"]: i for i, p in enumerate(providers)}
    return sorted(entries, key=lambda e: (order.get(e["provider"], 1 << 30), e["item_index"], e["sample"], e["attempt"]))


def _entry_public(e: dict) -> dict:
    keys = ("provider", "item_index", "item_id", "sample", "attempt", "stream_id", "receipt_hash", "status")
    return {k: e[k] for k in keys}


def _entry_hashes(seed: bytes, entries: list[dict]) -> list[bytes]:
    return [leaf_hash(j, derive_salt(seed, j), AUDIT_ENTRY, canonical_json(_entry_public(e))) for j, e in enumerate(entries)]


# ---- T-1: init ------------------------------------------------------------------------

EXAMPLE_CONFIG = {
    "audit_id": "kimi-vendor-audit-2026-12",
    "description": "Same open-weight model, several providers, compared against the official API.",
    "samples": 1,
    "params": {},
    "max_attempts": 6,
    "timeout_s": 600,
    "requests_per_minute": {"OPENROUTER_API_KEY": 18},
}

EXAMPLE_PROVIDERS = [
    {"label": "baseline", "name": "Moonshot (official)", "baseline": True, "max_concurrency": 1,
     "base_url": "https://api.moonshot.ai/v1", "model": "kimi-k2-REPLACE-ME", "api_key_env": "MOONSHOT_API_KEY"},
    {"label": "A", "name": "OpenRouter -> provider-a", "base_url": "https://openrouter.ai/api/v1",
     "model": "moonshotai/kimi-k2-REPLACE-ME", "api_key_env": "OPENROUTER_API_KEY",
     "extra_body": {"provider": {"order": ["provider-a"], "only": ["provider-a"], "allow_fallbacks": False}}},
    {"label": "B", "name": "OpenRouter -> provider-b", "base_url": "https://openrouter.ai/api/v1",
     "model": "moonshotai/kimi-k2-REPLACE-ME", "api_key_env": "OPENROUTER_API_KEY",
     "extra_body": {"provider": {"order": ["provider-b"], "only": ["provider-b"], "allow_fallbacks": False}}},
]

EXAMPLE_ITEMS = [
    {"id": "math-001", "category": "math",
     "messages": [{"role": "user", "content": "What is 37 * 43 + 11? Reply with the number only."}],
     "grader": {"type": "exact", "answer": "1602"}},
    {"id": "tool-001", "category": "tool_call",
     "messages": [{"role": "user", "content": "Look up the weather in Bandung, in celsius."}],
     "tools": [{"type": "function", "function": {"name": "get_weather", "parameters": {"type": "object",
               "properties": {"city": {"type": "string"}, "unit": {"type": "string", "enum": ["celsius", "fahrenheit"]}},
               "required": ["city", "unit"]}}}],
     "grader": {"type": "tool_call", "name": "get_weather", "args": {"city": "Bandung", "unit": "celsius"}}},
    {"id": "long-001", "category": "long_output",
     "messages": [{"role": "user", "content": "Write the numbers from 1 to 400, one per line, formatted as '<n>. ok'. "
                                              "No other text."}],
     "params": {"max_tokens": 8192},
     "grader": {"type": "long_output", "line_pattern": r"^\d+\. ok$", "expect": 400}},
    {"id": "needle-001", "category": "long_context",
     "messages": [{"role": "user", "content": ("Filler sentence about nothing in particular. " * 600)
                   + "The secret passphrase is MANGGIS-42. " + ("More filler text here. " * 600)
                   + "\n\nWhat is the secret passphrase?"}],
     "grader": {"type": "needle", "answer": "MANGGIS-42"}},
    {"id": "ref-001", "category": "reference",
     "messages": [{"role": "user", "content": "In exactly two sentences, explain what a Merkle tree is."}],
     "params": {"temperature": 0},
     "grader": {"type": "reference", "min_similarity": 0.5}},
]

AUDIT_GITIGNORE = "testset.jsonl\nauditor_key.pem\n*.pem\nsecrets/\nruns/\nproviders.json\n"


def init_audit(root: str | Path) -> AuditDir:
    ad = AuditDir(root)
    ad.root.mkdir(parents=True, exist_ok=True)
    for path, content in ((ad.config, json.dumps(EXAMPLE_CONFIG, indent=2)),
                          (ad.providers, json.dumps(EXAMPLE_PROVIDERS, indent=2)),
                          (ad.testset, "\n".join(json.dumps(it) for it in EXAMPLE_ITEMS) + "\n"),
                          (ad.root / ".gitignore", AUDIT_GITIGNORE)):
        if not path.exists():
            path.write_text(content)
    if not ad.key_path.exists():
        save_key(generate_key(), ad.key_path)
    ad.public.mkdir(exist_ok=True)
    return ad


# ---- T0: commit the test set --------------------------------------------------------

def commit_testset(root: str | Path, force: bool = False) -> dict:
    ad = AuditDir(root)
    if ad.audit_seal.exists():
        raise AuditError("this audit is already sealed; start a new audit_id instead of recommitting")
    if ad.testset_commit.exists() and not force:
        raise AuditError("test set already committed (pass force=True only if you have NOT published it yet)")
    if ad.manifest_entries():
        raise AuditError("calls were already made; recommitting now would undermine the audit")
    cfg, provs, items, key = ad.load_config(), ad.load_providers(), ad.load_items(), ad.key()
    seed = ad.secret("testset_seed")
    psalt = ad.secret("providers_salt")
    doc = {
        "version": AUDIT_VERSION,
        "type": "testset_commit",
        "audit_id": cfg["audit_id"],
        "n_items": len(items),
        "categories": dict(Counter(it["category"] for it in items)),
        "testset_root": merkle_root(_item_hashes(seed, items)).hex(),
        "grader_code_sha256": grader_code_sha256(),
        "stc_version": __version__,
        "config": cfg,
        "provider_labels": [p["label"] for p in provs],
        "baseline_label": baseline_label(provs),
        "providers_commitment": _sha256(psalt + canonical_json(_providers_public(provs))),
        "created_at": _now(),
    }
    doc = sign_doc(doc, key)
    ad.public.mkdir(parents=True, exist_ok=True)
    ad.testset_commit.write_text(json.dumps(doc, indent=2))
    return doc


def _load_commitment(ad: AuditDir) -> tuple[dict, dict, list[dict], list[dict], Ed25519PrivateKey]:
    """Load everything and refuse to continue if any committed input changed since T0."""
    if not ad.testset_commit.exists():
        raise AuditError("no test set commitment yet (run `stc audit commit-testset` first)")
    key = ad.key()
    doc = json.loads(ad.testset_commit.read_text())
    if not verify_doc(doc, public_key_hex(key.public_key())):
        raise AuditError("testset_commit.json signature does not match the auditor key")
    cfg, provs, items = ad.load_config(), ad.load_providers(), ad.load_items()
    checks = {
        "test items": merkle_root(_item_hashes(ad.secret("testset_seed"), items)).hex() == doc["testset_root"],
        "config": cfg == doc["config"],
        "providers": _sha256(ad.secret("providers_salt") + canonical_json(_providers_public(provs)))
        == doc["providers_commitment"],
        "grading code": grader_code_sha256() == doc["grader_code_sha256"],
    }
    changed = [k for k, ok in checks.items() if not ok]
    if changed:
        raise AuditError(f"committed inputs changed since commit-testset: {', '.join(changed)}")
    return doc, cfg, provs, items, key


# ---- T1: run ------------------------------------------------------------------------------

@dataclass
class RunSummary:
    calls: int = 0
    by_provider: dict = field(default_factory=lambda: defaultdict(Counter))


async def run_audit(
    root: str | Path,
    transports: dict[str, httpx.AsyncBaseTransport] | None = None,
    only: list[str] | None = None,
    on_progress: Callable[[str], None] | None = None,
) -> RunSummary:
    """Run every (provider, item, sample). Resumable: finished calls are skipped.

    Prints only progress and call statuses, never answers or grades: results stay
    unseen until the audit is sealed.
    """
    ad = AuditDir(root)
    if ad.audit_seal.exists():
        raise AuditError("audit is sealed; no more calls can be added")
    commit, cfg, provs, items, key = _load_commitment(ad)
    provs = [p for p in provs if not only or p["label"] in only]
    for p in provs:
        env = p.get("api_key_env")
        if env and not os.environ.get(env) and not (transports and p["label"] in transports):
            raise AuditError(f"provider {p['label']!r}: environment variable {env} is not set")

    ad.runs.mkdir(parents=True, exist_ok=True)
    store = Store(str(ad.store_path))
    attempts: dict[tuple, list[dict]] = defaultdict(list)
    for e in ad.manifest_entries():
        attempts[(e["provider"], e["item_id"], e["sample"])].append(e)
    write_lock = asyncio.Lock()
    summary = RunSummary()
    max_attempts = int(cfg["max_attempts"])
    say = on_progress or (lambda _m: None)

    def done(k: tuple) -> bool:
        tries = attempts.get(k, [])
        return bool(tries) and (not tries[-1]["retryable"] or len(tries) >= max_attempts)

    async def one_call(client: httpx.AsyncClient, p: dict, idx: int, item: dict, sample: int,
                       attempt: int) -> tuple[dict, float | None, str]:
        body: dict[str, Any] = {"model": p["model"], "messages": item["messages"], **cfg["params"],
                                **(item.get("params") or {})}
        if item.get("tools"):
            body["tools"] = item["tools"]
        body.update(p.get("extra_body") or {})
        body["stream"] = True
        body["stream_options"] = {"include_usage": True}
        headers = {"content-type": "application/json", "accept": "text/event-stream", **(p.get("headers") or {})}
        if p.get("api_key_env") and os.environ.get(p["api_key_env"]):
            headers["authorization"] = f"Bearer {os.environ[p['api_key_env']]}"
        session = StreamSession(body, key, store, run_id=f"{cfg['audit_id']}:{p['label']}", keep_requested_model=True)
        retryable, hint, message, http_status = False, None, "", None
        try:
            resp = await client.send(client.build_request(
                "POST", p["base_url"].rstrip("/") + "/chat/completions", json=body, headers=headers), stream=True)
            try:
                if resp.status_code != 200:
                    text = (await resp.aread()).decode("utf-8", "replace")
                    session.record_http_error(resp.status_code, text)
                    status, retryable, http_status = "http_error", resp.status_code in RETRYABLE_STATUS, resp.status_code
                    hint, message = retry_after_s(resp.headers, text), f"{resp.status_code} {error_message(text)}"
                else:
                    status = "incomplete"  # a stream that dies midway is evidence, not something to retry
                    try:
                        async for _ in iter_sse(resp.aiter_lines(), session):
                            pass
                        status = "complete"
                    except httpx.HTTPError as e:
                        session.record_error(f"{type(e).__name__}: {e}")
                    except ConnectionError:
                        pass
            finally:
                await resp.aclose()
        except httpx.HTTPError as e:  # failed before any response arrived
            session.record_error(f"{type(e).__name__}: {e}")
            status, retryable, message = "transport_error", True, f"{type(e).__name__}: {e}"[:160]
        receipt = session.finalize(status)
        entry = {"provider": p["label"], "item_index": idx, "item_id": item["id"], "sample": sample,
                 "attempt": attempt, "stream_id": receipt.stream_id, "receipt_hash": receipt_hash(receipt),
                 "status": status, "retryable": retryable, "http_status": http_status, "at": _now()}
        return entry, hint, message

    async def worker(client: httpx.AsyncClient, sem: asyncio.Semaphore, limiter: RateLimiter | None,
                     p: dict, idx: int, item: dict, sample: int):
        k = (p["label"], item["id"], sample)
        wait = 0.0
        while not done(k):
            attempt = len(attempts[k])
            if wait:
                await asyncio.sleep(wait)
            async with sem:
                if limiter is not None:
                    await limiter.acquire()
                entry, hint, message = await one_call(client, p, idx, item, sample, attempt)
            if entry["retryable"]:
                wait = hint if hint is not None else min(5.0 * 2 ** attempt, 60.0) + random.random()
                if limiter is not None and entry.get("http_status") == 429:
                    limiter.block_for(wait)  # the limit is per account: pause the whole group
            async with write_lock:
                attempts[k].append(entry)
                with ad.manifest.open("a") as f:
                    f.write(json.dumps(entry) + "\n")
                summary.calls += 1
                summary.by_provider[p["label"]][entry["status"]] += 1
                detail = f" ({message})" if message else ""
                retry = f"; retrying in {wait:.0f}s" if entry["retryable"] and not done(k) else ""
                say(f"[{p['label']}] {item['id']} s{sample} a{attempt}: {entry['status']}{detail}{retry}")

    limiters = {g: RateLimiter(float(rpm)) for g, rpm in cfg["requests_per_minute"].items()}
    clients = []
    tasks = []
    for p in provs:
        transport = (transports or {}).get(p["label"])
        client = httpx.AsyncClient(timeout=httpx.Timeout(float(cfg["timeout_s"]), connect=30.0), transport=transport)
        clients.append(client)
        sem = asyncio.Semaphore(int(p.get("max_concurrency", 4)))
        limiter = limiters.get(rate_group(p))
        for idx, item in enumerate(items):
            for sample in range(int(cfg["samples"])):
                tasks.append(worker(client, sem, limiter, p, idx, item, sample))
    try:
        await asyncio.gather(*tasks)
    finally:
        for c in clients:
            await c.aclose()
    return summary


async def check_providers(root: str | Path, transports: dict[str, httpx.AsyncBaseTransport] | None = None,
                          only: list[str] | None = None) -> list[dict]:
    """Preflight: one tiny streamed request per provider with the real settings. Nothing is recorded
    or committed, so it's safe to run before `commit-testset` and to repeat as often as needed."""
    ad = AuditDir(root)
    cfg, provs = ad.load_config(), ad.load_providers()
    provs = [p for p in provs if not only or p["label"] in only]
    limiters = {g: RateLimiter(float(rpm)) for g, rpm in cfg["requests_per_minute"].items()}
    store, key = Store(), generate_key()

    async def one(p: dict) -> dict:
        res = {"provider": p["label"], "name": p.get("name"), "ok": False, "status": None, "detail": "",
               "first_ms": None, "served_by": None, "model": None, "rate_group": rate_group(p)}
        env = p.get("api_key_env")
        if env and not os.environ.get(env) and not (transports and p["label"] in transports):
            res["detail"] = f"environment variable {env} is not set"
            return res
        body: dict[str, Any] = {"model": p["model"], **cfg["params"],
                                "messages": [{"role": "user", "content": "Reply with the single word: ok"}]}
        body.update(p.get("extra_body") or {})
        body |= {"stream": True, "stream_options": {"include_usage": True}}
        headers = {"content-type": "application/json", "accept": "text/event-stream", **(p.get("headers") or {})}
        if env and os.environ.get(env):
            headers["authorization"] = f"Bearer {os.environ[env]}"
        if (lim := limiters.get(rate_group(p))) is not None:
            await lim.acquire()
        session = StreamSession(body, key, store, run_id=None)
        try:
            async with httpx.AsyncClient(timeout=httpx.Timeout(float(cfg["timeout_s"]), connect=30.0),
                                         transport=(transports or {}).get(p["label"])) as client:
                async with client.stream("POST", p["base_url"].rstrip("/") + "/chat/completions",
                                         json=body, headers=headers) as resp:
                    res["status"] = resp.status_code
                    if resp.status_code != 200:
                        res["detail"] = error_message((await resp.aread()).decode("utf-8", "replace"))
                        return res
                    try:
                        async for _ in iter_sse(resp.aiter_lines(), session):
                            pass
                        res["ok"] = True
                    except ConnectionError:
                        res["detail"] = "stream ended without [DONE]"
        except httpx.HTTPError as e:
            res["detail"] = f"{type(e).__name__}: {e}"[:160]
            return res
        view = assemble([{"index": i, "kind": k, "payload": decode_text(d)} for i, (k, d) in enumerate(session.leaves)])
        for k, d in session.leaves:
            if k == "extra":
                f = json.loads(decode_text(d))
                if f.get("in") == "chunk" and f.get("field") == "provider":
                    res["served_by"] = f.get("value")
                if f.get("in") == "chunk" and f.get("field") == "model":
                    res["model"] = f.get("value")
        first = [t for (k, _), t in zip(session.leaves, session.times) if k in ("content", "reasoning")]
        res["first_ms"] = first[0] if first else None
        res["detail"] = f"replied {view['content'].strip()[:40]!r}" + (f" ({session.finish_reason})" if session.finish_reason else "")
        return res

    results = await asyncio.gather(*(one(p) for p in provs))
    shared = Counter(r["rate_group"] for r in results)
    for r in results:
        if shared[r["rate_group"]] > 1 and r["rate_group"] not in cfg["requests_per_minute"]:
            r["warning"] = (f"{shared[r['rate_group']]} providers share {r['rate_group']!r} but config has no "
                            "requests_per_minute for it")
    return results


# ---- T2: seal -------------------------------------------------------------------------------

def seal_audit(root: str | Path) -> dict:
    ad = AuditDir(root)
    if ad.audit_seal.exists():
        raise AuditError("already sealed; a second seal would defeat the point")
    commit, cfg, provs, items, key = _load_commitment(ad)
    entries = _sorted_entries(ad.manifest_entries(), provs)
    if not entries:
        raise AuditError("nothing to seal: no calls were made")
    store = Store(str(ad.store_path))
    for e in entries:
        stored = store.get(e["stream_id"])
        if stored is None or receipt_hash(stored.receipt) != e["receipt_hash"]:
            raise AuditError(f"manifest entry {e['stream_id']} does not match the transcript store")
    expected = {(p["label"], it["id"], s) for p in provs for it in items for s in range(int(cfg["samples"]))}
    have = {(e["provider"], e["item_id"], e["sample"]) for e in entries}
    doc = {
        "version": AUDIT_VERSION,
        "type": "audit_seal",
        "audit_id": cfg["audit_id"],
        "testset_commit_hash": doc_hash(commit),
        "testset_root": commit["testset_root"],
        "audit_root": merkle_root(_entry_hashes(ad.secret("audit_seed"), entries)).hex(),
        "n_entries": len(entries),
        "entries_per_provider": dict(Counter(e["provider"] for e in entries)),
        "status_counts": {lbl: dict(Counter(e["status"] for e in entries if e["provider"] == lbl))
                          for lbl in [p["label"] for p in provs]},
        "missing_calls": len(expected - have),
        "sealed_at": _now(),
    }
    doc = sign_doc(doc, key)
    ad.audit_seal.write_text(json.dumps(doc, indent=2))
    return doc


def _load_sealed(ad: AuditDir) -> tuple[dict, dict, dict, list[dict], list[dict], list[dict], Ed25519PrivateKey]:
    commit, cfg, provs, items, key = _load_commitment(ad)
    if not ad.audit_seal.exists():
        raise AuditError("not sealed yet: run `stc audit seal` (and publish it) before grading")
    seal = json.loads(ad.audit_seal.read_text())
    entries = _sorted_entries(ad.manifest_entries(), provs)
    if not verify_doc(seal, public_key_hex(key.public_key())) \
            or merkle_root(_entry_hashes(ad.secret("audit_seed"), entries)).hex() != seal["audit_root"] \
            or seal["testset_commit_hash"] != doc_hash(commit):
        raise AuditError("audit_seal.json does not match the recorded calls")
    return commit, seal, cfg, provs, items, entries, key


# ---- T3: grade ---------------------------------------------------------------------------

def _view(stored) -> tuple[dict, list[dict]]:
    leaves = [{"index": i, "kind": k, "payload": decode_text(d), "t_ms": t}
              for i, ((k, d), t) in enumerate(zip(stored.leaves, stored.times))]
    view = assemble(leaves)
    view["finish_reason"] = stored.receipt.finish_reason
    return view, leaves


def _bootstrap_ci(values: list[int], n: int = 2000, seed: int = 12345) -> tuple[float, float]:
    if not values:
        return (float("nan"), float("nan"))
    rng = random.Random(seed)
    means = sorted(sum(rng.choices(values, k=len(values))) / len(values) for _ in range(n))
    return means[int(0.025 * n)], means[int(0.975 * n) - 1]


def _pct(xs: list[float], q: float) -> float | None:
    xs = sorted(x for x in xs if x is not None)
    if not xs:
        return None
    return xs[min(len(xs) - 1, int(round(q * (len(xs) - 1))))]


def grade_audit(root: str | Path) -> dict:
    from .opening import timing

    ad = AuditDir(root)
    commit, seal, cfg, provs, items, entries, key = _load_sealed(ad)
    store = Store(str(ad.store_path))
    by_id = {it["id"]: it for it in items}
    base = baseline_label(provs)
    final: dict[tuple, dict] = {}
    for e in entries:  # sorted by attempt, so the last write wins
        final[(e["provider"], e["item_id"], e["sample"])] = e

    views: dict[tuple, tuple] = {}
    for k, e in final.items():
        stored = store.get(e["stream_id"])
        views[k] = (stored, *_view(stored))

    calls = []
    for (lbl, iid, s), e in sorted(final.items(), key=lambda kv: (kv[1]["provider"], kv[1]["item_index"], kv[0][2])):
        stored, view, leaves = views[(lbl, iid, s)]
        item = by_id[iid]
        bkey = (base, iid, s) if (base, iid, s) in views else (base, iid, 0)
        bview = views[bkey][1] if bkey in views and views[bkey][0].receipt.status == "complete" else None
        g = graders.grade(item, view if e["status"] in ("complete", "incomplete") else None,
                          bview if lbl != base else None)
        if lbl == base and item["grader"]["type"] == "reference":
            g = {"ok": None, "truncated": g["truncated"], "detail": "baseline is the reference"}
        t = timing(leaves, stored.receipt.n_request_leaves)
        usage = stored.receipt.usage or {}
        ctoks = usage.get("completion_tokens")
        out_chars = len(view["content"]) + len(view["reasoning"]) + sum(len(c["arguments"]) for c in view["tool_calls"])
        gen_s = ((t["last_ms"] or 0) - (t["first_ms"] or 0)) / 1000
        calls.append({
            "provider": lbl, "item_id": iid, "category": item["category"], "sample": s, "attempt": e["attempt"],
            "stream_id": e["stream_id"], "status": e["status"], "finish_reason": view["finish_reason"],
            "ok": g["ok"], "truncated": g["truncated"], "detail": g["detail"], "similarity": g.get("similarity"),
            "ttft_ms": t["first_ms"], "total_ms": t["last_ms"], "max_gap_ms": t["max_gap_ms"],
            "out_chars": out_chars, "completion_tokens": ctoks,
            "tokens_per_s": round(ctoks / gen_s, 1) if ctoks and gen_s > 0 else None,
            "tokens_per_char": round(ctoks / out_chars, 4) if ctoks and out_chars else None,
        })

    base_tpc = {(c["item_id"], c["sample"]): c["tokens_per_char"] for c in calls if c["provider"] == base}
    summary = {}
    categories = sorted({it["category"] for it in items})
    for p in provs:
        lbl = p["label"]
        mine = [c for c in calls if c["provider"] == lbl]
        graded = [int(c["ok"]) for c in mine if c["ok"] is not None]
        lo, hi = _bootstrap_ci(graded)
        ratios = [c["tokens_per_char"] / base_tpc[(c["item_id"], c["sample"])] for c in mine
                  if c["tokens_per_char"] and base_tpc.get((c["item_id"], c["sample"]))]
        summary[lbl] = {
            "calls": len(mine),
            "accuracy": round(sum(graded) / len(graded), 4) if graded else None,
            "accuracy_ci95": [round(lo, 4), round(hi, 4)] if graded else None,
            "graded": len(graded),
            "by_category": {cat: (lambda xs: round(sum(xs) / len(xs), 4) if xs else None)(
                [int(c["ok"]) for c in mine if c["category"] == cat and c["ok"] is not None]) for cat in categories},
            "truncation_rate": round(sum(c["truncated"] for c in mine) / len(mine), 4) if mine else None,
            "error_rate": round(sum(c["status"] not in ("complete",) for c in mine) / len(mine), 4) if mine else None,
            "ttft_ms_p50": _pct([c["ttft_ms"] for c in mine], 0.5),
            "ttft_ms_p95": _pct([c["ttft_ms"] for c in mine], 0.95),
            "tokens_per_s_p50": _pct([c["tokens_per_s"] for c in mine], 0.5),
            "billing_vs_baseline_p50": round(statistics.median(ratios), 3) if ratios and lbl != base else None,
        }

    flagged = []
    base_ok = {(c["item_id"], c["sample"]): c["ok"] for c in calls if c["provider"] == base}
    for c in calls:
        if c["provider"] == base:
            continue
        reasons = []
        if c["ok"] is False and base_ok.get((c["item_id"], c["sample"])) is True:
            reasons.append(f"failed where baseline passed ({c['detail']})")
        if c["truncated"]:
            reasons.append(f"truncated (finish_reason={c['finish_reason']}, {c['detail']})")
        if c["status"] != "complete":
            reasons.append(f"status {c['status']}")
        if reasons:
            flagged.append({"provider": c["provider"], "item_id": c["item_id"], "sample": c["sample"],
                            "reasons": reasons, "completion_tokens": c["completion_tokens"], "out_chars": c["out_chars"]})

    results = {"audit_id": cfg["audit_id"], "baseline": base, "testset_root": commit["testset_root"],
               "audit_root": seal["audit_root"], "sealed_at": seal["sealed_at"], "graded_at": _now(),
               "summary": summary, "flagged": flagged}
    ad.results.mkdir(parents=True, exist_ok=True)
    (ad.results / "calls.jsonl").write_text("\n".join(json.dumps(c) for c in calls) + "\n")
    (ad.results / "results.json").write_text(json.dumps(results, indent=2))
    (ad.results / "report.md").write_text(render_report(results, commit, seal, categories, ad))
    return results


def _fmt(v, kind: str = "") -> str:
    if v is None:
        return "–"
    if kind == "pct":
        return f"{100 * v:.1f}%"
    if kind == "ms":
        return f"{v / 1000:.1f}s"
    if kind == "x":
        return f"{v:.2f}×"
    return str(v)


def render_report(results: dict, commit: dict, seal: dict, categories: list[str], ad: AuditDir) -> str:
    refs = json.loads(ad.log_refs.read_text()) if ad.log_refs.exists() else {}
    s = results["summary"]
    base = results["baseline"]
    lines = [
        f"# Audit report: {results['audit_id']}",
        "",
        f"- Test set: {commit['n_items']} hidden items, committed {commit['created_at']}"
        + (f" ([log entry]({refs['testset_commit']}))" if refs.get("testset_commit") else ""),
        f"- Calls sealed {seal['sealed_at']}" + (f" ([log entry]({refs['audit_seal']}))" if refs.get("audit_seal") else "")
        + f", graded {results['graded_at']}",
        f"- `testset_root` {commit['testset_root']}",
        f"- `audit_root` {seal['audit_root']}",
        f"- Auditor key `{commit['public_key']}`",
        f"- Baseline: **{base}**. Providers are labeled; differences are measurements against the baseline, "
        "not proof of substitution.",
        "",
        "## Summary",
        "",
        "| Provider | Accuracy (95% CI) | Truncated | Errors | First token p50 / p95 | Tokens/s p50 | Billing vs baseline |",
        "|---|---|---|---|---|---|---|",
    ]
    for lbl, r in s.items():
        ci = r["accuracy_ci95"]
        acc = f"{_fmt(r['accuracy'], 'pct')} ({_fmt(ci[0], 'pct')}–{_fmt(ci[1], 'pct')})" if ci else "–"
        lines.append(f"| {lbl}{' (baseline)' if lbl == base else ''} | {acc} | {_fmt(r['truncation_rate'], 'pct')} | "
                     f"{_fmt(r['error_rate'], 'pct')} | {_fmt(r['ttft_ms_p50'], 'ms')} / {_fmt(r['ttft_ms_p95'], 'ms')} | "
                     f"{_fmt(r['tokens_per_s_p50'])} | {_fmt(r['billing_vs_baseline_p50'], 'x')} |")
    lines += ["", "## Accuracy by category", "", "| Provider | " + " | ".join(categories) + " |",
              "|---|" + "---|" * len(categories)]
    for lbl, r in s.items():
        lines.append(f"| {lbl} | " + " | ".join(_fmt(r["by_category"][c], "pct") for c in categories) + " |")
    lines += ["", "## Flagged calls (candidates for a public challenge)", ""]
    if not results["flagged"]:
        lines.append("None.")
    for f in results["flagged"][:50]:
        lines.append(f"- **{f['provider']}** `{f['item_id']}` (sample {f['sample']}): " + "; ".join(f["reasons"])
                     + f" (billed {f['completion_tokens']} tokens for {f['out_chars']} chars)")
    lines += ["", "## Verify a result yourself", "",
              "Each challenge file reveals one test item and one provider's full response, with proofs back to "
              "both published roots. Everything else stays hidden.", "",
              "```", "pip install committed-streams", f"stc verify-challenge <file> --pubkey {commit['public_key']}", "```", ""]
    return "\n".join(lines)


# ---- T4: challenge -----------------------------------------------------------------------

def _identity_leaves(stored) -> list[int]:
    """Request params (they name the routed provider) and provider-identifying response metadata."""
    out = list(range(stored.receipt.n_request_leaves))
    out = [i for i in out if stored.leaves[i][0] == "request_meta"]
    for i, (kind, data) in enumerate(stored.leaves):
        if kind == "extra":
            try:
                d = json.loads(decode_text(data))
            except json.JSONDecodeError:
                continue
            if d.get("in") == "chunk" and d.get("field") in IDENTITY_FIELDS:
                out.append(i)
    return out


def make_challenge(root: str | Path, item_id: str, provider: str, sample: int = 0, attempt: int | None = None,
                   anonymize: bool = False) -> dict:
    """Reveal one item and one provider's full response, with proofs to both published roots.

    `anonymize=True` redacts the request parameters and provider-identifying metadata (their kind
    and timing stay provable), so a challenge can be published while the provider stays a label."""
    ad = AuditDir(root)
    commit, seal, cfg, provs, items, entries, key = _load_sealed(ad)
    idx = next((i for i, it in enumerate(items) if it["id"] == item_id), None)
    if idx is None:
        raise AuditError(f"no item {item_id!r}")
    matches = [j for j, e in enumerate(entries)
               if e["provider"] == provider and e["item_id"] == item_id and e["sample"] == sample
               and (attempt is None or e["attempt"] == attempt)]
    if not matches:
        raise AuditError(f"no recorded call for provider {provider!r}, item {item_id!r}, sample {sample}")
    j = matches[-1]
    tseed, aseed = ad.secret("testset_seed"), ad.secret("audit_seed")
    stored = Store(str(ad.store_path)).get(entries[j]["stream_id"])
    [ipath] = inclusion_paths([idx], _item_hashes(tseed, items))
    [epath] = inclusion_paths([j], _entry_hashes(aseed, entries))
    return {
        "version": CHALLENGE_VERSION,
        "testset_commit": commit,
        "audit_seal": seal,
        "item": {"index": idx, "payload": decode_text(canonical_json(items[idx])), "salt": derive_salt(tseed, idx).hex(),
                 "path": [p.hex() for p in ipath]},
        "entry": {"index": j, "payload": decode_text(canonical_json(_entry_public(entries[j]))),
                  "salt": derive_salt(aseed, j).hex(), "path": [p.hex() for p in epath]},
        "call": make_opening(stored.receipt, stored.seed, stored.leaves, range(stored.receipt.n_leaves), stored.times,
                             redact=_identity_leaves(stored) if anonymize else ()),
        "log_refs": json.loads(ad.log_refs.read_text()) if ad.log_refs.exists() else {},
    }


@dataclass
class ChallengeResult:
    ok: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    item: dict | None = None
    entry: dict | None = None
    call: VerificationResult | None = None
    grade: dict | None = None
    timing: dict | None = None


def verify_challenge(doc: dict, trusted_public_key: str | None = None) -> ChallengeResult:
    """Check every link: item in the committed test set, call in the sealed audit,
    response and timing in the auditor-signed receipt."""
    errs: list[str] = []
    warns: list[str] = []
    if doc.get("version") != CHALLENGE_VERSION:
        return ChallengeResult(False, [f"unknown challenge version {doc.get('version')!r}"])
    commit, seal = doc.get("testset_commit") or {}, doc.get("audit_seal") or {}
    auditor = commit.get("public_key")
    if not verify_doc(commit, trusted_public_key):
        errs.append("testset commitment signature invalid" + (" or untrusted signer" if trusted_public_key else ""))
    if not verify_doc(seal, auditor):
        errs.append("audit seal not validly signed by the same auditor key")
    if commit.get("type") != "testset_commit" or seal.get("type") != "audit_seal":
        errs.append("wrong document types")
    if seal.get("testset_commit_hash") != doc_hash(commit) or seal.get("testset_root") != commit.get("testset_root"):
        errs.append("seal does not refer to this test set commitment")
    if errs:
        return ChallengeResult(False, errs)

    # 1. the item was in the test set committed at T0
    it = doc["item"]
    try:
        h = leaf_hash(it["index"], bytes.fromhex(it["salt"]), AUDIT_ITEM, encode_text(it["payload"]))
        item_ok = verify_inclusion(it["index"], commit["n_items"], h, [bytes.fromhex(p) for p in it["path"]],
                                   bytes.fromhex(commit["testset_root"]))
        item = json.loads(it["payload"])
    except (KeyError, ValueError, TypeError) as e:
        return ChallengeResult(False, [f"malformed item proof: {e}"])
    if not item_ok:
        errs.append("item is not in the committed test set")

    # 2. this call was recorded in the audit sealed at T2
    en = doc["entry"]
    try:
        h = leaf_hash(en["index"], bytes.fromhex(en["salt"]), AUDIT_ENTRY, encode_text(en["payload"]))
        entry_ok = verify_inclusion(en["index"], seal["n_entries"], h, [bytes.fromhex(p) for p in en["path"]],
                                    bytes.fromhex(seal["audit_root"]))
        entry = json.loads(en["payload"])
    except (KeyError, ValueError, TypeError) as e:
        return ChallengeResult(False, [f"malformed entry proof: {e}"])
    if not entry_ok:
        errs.append("call is not in the sealed audit")
    if entry.get("item_index") != it["index"] or entry.get("item_id") != item.get("id"):
        errs.append("sealed entry refers to a different item")

    # 3. the response is the one the auditor signed, and it answers this item
    call = verify_opening(doc["call"], trusted_public_key=auditor)
    if not call.ok:
        errs += [f"call: {e}" for e in call.errors]
    else:
        if receipt_hash(call.receipt) != entry.get("receipt_hash"):
            errs.append("receipt does not match the sealed entry")
        if call.receipt.run_id != f"{commit['audit_id']}:{entry.get('provider')}":
            errs.append("receipt belongs to a different audit or provider")
        msgs = [m["message"] for m in call.assembled()["request_messages"]]
        if not call.full_request or msgs != item.get("messages"):
            errs.append("the call's request is not this item's prompt")
        if not call.full_response:
            errs.append("challenge must cover the whole response")
        hidden = [r for r in call.redacted if r["kind"] not in REDACTABLE_KINDS]
        if hidden:
            errs.append(f"challenge redacts model output ({len(hidden)} pieces); only metadata may be redacted")
        elif call.redacted:
            warns.append(f"{len(call.redacted)} identifying metadata pieces redacted (request params / provider "
                         "fields); their kind and timing are still verified")

    grade = tim = None
    if not errs and call is not None:
        view = call.assembled()
        view["finish_reason"] = call.receipt.finish_reason
        grade = graders.grade(item, view if entry.get("status") in ("complete", "incomplete") else None)
        if grader_code_sha256() != commit.get("grader_code_sha256"):
            warns.append("your installed grader code differs from the committed version; the re-grade may differ")
        tim = call.timing()
    if not doc.get("log_refs"):
        warns.append("no transparency-log references attached: check the published entries for both documents")
    return ChallengeResult(not errs, errs, warns, item, entry, call, grade, tim)
