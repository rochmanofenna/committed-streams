# Birdwatch

[birdwatchai.vercel.app](https://birdwatchai.vercel.app) · This repository holds Birdwatch's engine and its command-line tool, `stc`.

**Signed, selectively-openable receipts for every LLM call, and linked receipts for whole agent runs.**

An OpenAI-compatible proxy that commits to each call (the request and the
streamed response, including tool calls and reasoning) *as it streams*,
then signs a compact receipt. Later, anyone holding the receipt's owner's
openings can check claims like:

- "the model said *this sentence*" (nothing else revealed)
- "the model called `issue_refund(order_id="123")`" (just the tool call)
- "*after* the tool returned X, the model told the customer Y" (two pieces of one call)
- "these are steps 1..k of the agent's run, in order, nothing spliced or dropped"

```
agent ──► stc proxy ──► upstream (OpenAI / vLLM / anything OpenAI-compatible)
             │  request committed first (params + one leaf per message, incl. tool results)
             │  response streamed through unchanged; each delta → typed leaf
             │  (content / reasoning / refusal / tool_call) → streaming Merkle tree, O(log n) state
             └► last chunk: {"choices": [], "x_stc_receipt": {root, leaf counts, model, usage,
                                                             run_id, step, prev_receipt_hash, sig}}
```

## Audits

- [Kimi K3.1 Pro, 2026-11](audits/kimi-2026-12/README.md): the official API and seven other endpoints serving Kimi K3.1 Pro,
  audited with 100 hidden questions. No evidence of degradation; the official API was the slowest to respond; every result is
  independently verifiable.

## Quickstart

```bash
pip install -e ".[dev]"
python examples/demo.py          # a 2-step refund-agent run + proofs + forgeries, all in-process
pytest -q                        # 191 tests
```

Run it for real:

```bash
stc mock-upstream --port 9000                                   # or skip, and point at a real upstream
STC_PROXY_API_KEY=change-me stc serve --upstream-base-url http://127.0.0.1:9000/v1 --port 8080
#   OpenAI:  STC_UPSTREAM_API_KEY=sk-... stc serve --upstream-base-url https://api.openai.com/v1
#   vLLM:    stc serve --upstream-base-url http://127.0.0.1:8000/v1   (bind vLLM to localhost, set --api-key)
#   Ollama:  stc serve --upstream-base-url http://127.0.0.1:11434/v1
```

Existing agent code changes its `base_url` and adds one header per run:

```python
from openai import OpenAI
client = OpenAI(base_url="http://127.0.0.1:8080/v1", api_key="change-me")
resp = client.chat.completions.create(model="mock-model-1", tools=TOOLS, messages=msgs,
                                      extra_headers={"x-stc-run-id": "run-42"})   # links steps
receipt = resp.model_extra["x_stc_receipt"]
```

Choose what to reveal, then verify offline:

```bash
stc leaves --id stc_...                                   # owner view: index, kind, payload of every leaf
stc open   --id stc_... --kinds tool_call --out call.json # just the tool call
stc open   --id stc_... --indices 3 --chars 0:40 --out q.json   # a request message + a quote
stc verify call.json --pubkey <key from GET /v1/stc/public-key>

stc run run-42 --out run.json && stc verify-run run.json --pubkey <key>
```

Opening selectors (CLI flags or query params on `/v1/stc/receipts/{id}/opening`) are unioned:
`start/end` (leaf range), `chars a:b` (model-text range; any interleaved tool-call/reasoning leaves
inside the quote are opened too), `indices`, `kinds`, `include_request`. No selector = the whole response.

## How it works

| Piece | What it does |
|---|---|
| **Leaves** | `H(0x00 ‖ "stc/v3" ‖ kind ‖ index ‖ t_ms ‖ inner)` with `inner = H("stc-inner" ‖ salt ‖ len ‖ payload)`. Kind binds *what* it is (a tool call can't pass as text, output can't pass as input); index binds position; `t_ms` binds *when* it arrived (ms since the request was sent); a 128-bit per-leaf salt (HMAC of a per-call secret seed) stops brute-forcing hidden leaves from sibling hashes. Because kind and time sit outside `inner`, a piece can be **redacted**: its content stays hidden but its kind and arrival time are still proven. |
| **Layout** | Leaves `[0, n_request_leaves)`: `request_meta` (model, tools, sampling params) + one `request_message` per input message. Then the response: `content`, `reasoning`, `refusal`, `tool_call` (one per streamed tool-call delta, canonical JSON), then one `tool_call_assembled` per complete call at the end of the stream (a call is shown complete only if this leaf is opened). Any other non-empty field the client receives (e.g. `annotations`, `audio`, `logprobs`, non-text content parts) is committed as an `extra` leaf, so `full_response` never overstates coverage. Top-level chunk fields (`model`, `system_fingerprint`, `provider`, `id`, `usage`, `error`, …) become `extra` leaves when they first appear and again whenever they change, so a mid-stream switch is recorded where it happened. |
| **Tree** | RFC 6962 / 9162 Merkle tree built in one pass from a stack of peaks: O(log n) memory, O(log n) proof per leaf. |
| **Receipt** | Ed25519-signed `{stream_id, model, n_request_leaves, n_leaves, root, status, finish_reason, usage, created_at, run_id, step, prev_receipt_hash, t0_unix_ms}`. |
| **Opening** | Any set of leaves, each either opened (payload + salt) or redacted (kind + time + inner hash), with audit paths, plus the receipt. Gaps are reported, so withheld context is always visible. `timing()` gives first-piece latency, last piece, and the longest stall, using redacted pieces too. Tool calls are rebuilt from their deltas; partly opened calls are flagged. |
| **Runs** | Calls sharing an `x-stc-run-id` get `step = 1, 2, …` and `prev_receipt_hash = H(previous signed receipt)`, assigned atomically. `verify_run` checks signatures, steps, and links. |

Behaviors worth knowing:
- Tool results the agent feeds back are committed as `request_message` leaves of the next call, so "the tool returned X" is provable *as what the agent told the model*.
- Non-streaming requests are streamed from upstream internally, so they get receipts too.
- Truncation is committed: if upstream dies or the client disconnects, whatever was generated is signed with `status: "incomplete"`.
- Bearer-key comparison is constant-time.

## Committed audits (`stc audit`)

Test several providers serving the same open-weight model, and make the results impossible to quietly fake.
The order of operations is what makes it credible:

```
T0  stc audit commit-testset DIR   hidden items + grading code + config + provider list → signed root   → publish
T1  stc audit run DIR              every call committed piece by piece, timestamped, auditor-signed
T2  stc audit seal DIR             one root over every (provider, item, sample, attempt) → signed          → publish
T3  stc audit grade DIR            only after sealing, with the hash-committed grading code → report.md
T4  stc audit challenge DIR --item ID --provider LABEL [--anonymize]   reveal one item; the rest stay hidden
    stc verify-challenge FILE --pubkey KEY                            anyone checks it offline
```

```bash
stc audit init my-audit          # templates: config.json, providers.json, testset.jsonl (+ auditor key)
#   edit providers.json (official API as baseline + OpenRouter-pinned providers), write testset.jsonl
stc audit check my-audit         # one tiny request per provider; records nothing; fix failures now
stc audit commit-testset my-audit
cosign sign-blob --bundle my-audit/public/testset_commit.json.bundle my-audit/public/testset_commit.json
ots stamp my-audit/public/testset_commit.json
stc audit run my-audit           # resumable; prints statuses only, never answers
stc audit seal my-audit          # then cosign + ots the seal, BEFORE looking at anything
stc audit grade my-audit         # results/report.md
stc audit challenge my-audit --item long-07 --provider B --anonymize
```

Rate limits: providers that share an API key (e.g. every OpenRouter-routed entry) share one account limit.
Set it in `config.json` as `"requests_per_minute": {"OPENROUTER_API_KEY": 18}` (rate group = the provider's
`api_key_env`, or an explicit `rate_group`); a 429 pauses the whole group, retries honor `Retry-After` /
`X-RateLimit-Reset`, and `max_concurrency` caps parallel requests per provider (e.g. 1 for a new Moonshot account).
These settings are part of the committed config, so decide them before `commit-testset`; `stc audit check` warns
when several providers share a key with no limit set.

Guards built into the tooling: calls are refused before the test set is committed or after the audit is sealed;
any change to the test items, config, provider list, or grading code after T0 is refused; grading is refused
before sealing; a second seal is refused; failed attempts (HTTP errors, retries, streams that die midway) are
committed and sealed like any other call.

A challenge links: item ∈ committed test set → sealed entry (provider, item, attempt, receipt hash) → auditor-signed
receipt → full response with per-piece timing and billed usage. `--anonymize` redacts the request parameters and
provider-identifying metadata (e.g. OpenRouter's provider slug) so a provider can stay "Provider B" in public;
the verifier checks that only metadata was redacted, never model output. Item format and graders: `stc/graders.py`.

Grading reports, per provider vs. the baseline: accuracy with bootstrap 95% CIs (overall and per category), truncation
rate, error rate, first-token latency p50/p95, tokens/s, and billed-tokens-per-character relative to the baseline.
Differences are measurements, not proof of substitution.

## Trust model: what a receipt proves

**Proves:** the key holder committed to exactly these leaves (kind, position, content) for this call, labeled with this model/usage, as step *k* of this run. Edits, insertions, deletions, reordering, relabeling (kind, model, section), truncation, and run splicing/reordering are all detected. See `tests/`.

**Doesn't prove (yet):**
- **That the model label is true / the operator didn't lie before signing.** Needs the proxy + inference inside a GPU TEE with attestation in the receipt.
- **That a tool result is what the external system actually returned.** It proves what the agent *told the model*. Truth needs the tool provider's signature or a TLS-based proof (zkTLS/TLSNotary). That's the main open problem for agent use.
- **That nothing was withheld after step k.** A prefix of a run verifies. A public transparency log of receipt hashes closes this.
- **Token-level billing.** Leaves are deltas, not token IDs (audits compare billed tokens per character against the baseline instead).
- **Wall-clock honesty.** `t_ms` and `t0_unix_ms` are what the signer's clock said. For audits, the published log entries (Rekor / OpenTimestamps) are what anchor T0 and T2 in time.
- **Multi-tenant isolation.** Anyone with the proxy key can open any stream or append to any run ID. Fine for one operator; per-tenant auth is roadmap.
- `stc_key.pem` is the whole trust anchor (unencrypted on disk), and `stc.db` holds plaintext transcripts + seeds. Protect both.

## Relation to HSSA-STC

The streaming trace commitment from the HSSA-STC notes, with three changes:
1. **Merkle tree instead of a hash chain**: O(log n) openings with the same one-pass, small-state streaming.
2. **Salted (and now typed) leaves**: selective opening needs hiding; the original scheme is non-hiding.
3. **No public sketches**: with challenges from `H("bef-init" ‖ ctx)` the committer knows `r` in advance and can forge sketch collisions, so binding comes from the hash anyway, and sketches leak linear combinations of hidden content. `stc/hssa_sketch.py` + `tests/test_sketch_forgery.py` demonstrate the forgery and show the tree catches it.

## Layout

```
stc/hashing.py        typed leaf/node hashes, salts, leaf kinds
stc/tree.py           streaming RFC 6962 tree, inclusion proofs
stc/committer.py      one-pass committer
stc/receipt.py        signed receipts, receipt_hash, keys
stc/opening.py        openings (any leaf set), verification, assembly, selectors
stc/run.py            run-chain verification
stc/session.py        commit one call as it streams (timestamps, top-level fields, errors) + SSE parsing
stc/proxy.py          OpenAI-compatible committing proxy (FastAPI)
stc/audit.py          committed audits: commit-testset, run, seal, grade, challenge, verify_challenge
stc/graders.py        deterministic graders for audit items (hash-committed at T0)
stc/store.py          sqlite: transcripts, seeds, receipts, run heads
stc/mock_upstream.py  fake upstream (text, tool calls, reasoning)
stc/cli.py            keygen | serve | mock-upstream | leaves | open | verify | run | verify-run | audit | verify-challenge
stc/hssa_sketch.py    reference HSSA sketches (forgery regression test)
```

## Roadmap

1. **Tool-execution proxy + policy gate**: commit real tool calls/results at the execution boundary (the agent can't skip it), with spending limits / allowlists / human approval for irreversible actions
2. Signed or TLS-proven tool results
3. Transparency log of receipt hashes + periodic anchoring
4. GPU TEE attestation → provable model identity
5. Token-level leaves (vLLM token IDs) → verifiable billing
6. Per-tenant auth; compact multi-leaf proofs; a static verifier web page
