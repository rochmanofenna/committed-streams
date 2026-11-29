# Audit: Kimi K3.1 Pro across 8 endpoints (2026-11)

## What this is

Many companies serve the same open-weight model, Kimi K3.1 Pro. They can differ in ways you can't see from the
outside: weight quantization, truncated outputs, broken tool calls, or billing. This audit sent the same 100 hidden
questions to 8 endpoints:

- **baseline**: the official Moonshot API, used as the reference.
- **A to G**: 7 providers serving the same model through OpenRouter, each pinned to one provider endpoint with
  fallbacks disabled. All are named in the table below.

The questions cover math (35), tool calls (25), long-context recall (20) and long outputs (20). Every call went
through a recording proxy ([`stc`](../../README.md)), which signs a receipt for each call. The receipt commits to
every piece of the request and of the streamed response.

- Official results: [report.md](report.md)
- A secondary re-grade that also accepts "98,280" for "98280": [regrade.md](regrade.md)

## Providers

| Label | Provider | Route | Listed precision | Input / output price per 1M tokens |
|---|---|---|---|---|
| baseline | Moonshot (official API) | direct, `api.moonshot.ai`, model `kimi-k3.1-pro` | not listed | $2 / $10 (Moonshot's published API price, checked 2026-11-29) |
| A | Relace | OpenRouter, pinned `relace/fp4` | fp4 | $0.2403 / $8.1523 |
| B | Wafer US | OpenRouter, pinned `wafer/us` | mxfp4 | $0.2530 / $8.8000 |
| C | Decart | OpenRouter, pinned `decart/mxfp4` | mxfp4 | $1.2400 / $6.2000 |
| D | Morph | OpenRouter, pinned `morph/fp8` | fp8 | $1.3750 / $9.0000 |
| E | Together | OpenRouter, pinned `together` | not disclosed | $2.0000 / $10.0000 |
| F | Modal (control) | OpenRouter, pinned `modal/mxfp4` | mxfp4 | $2.0000 / $10.0000 |
| G | Moonshot AI via OpenRouter | OpenRouter, pinned `moonshotai/mxfp4` | mxfp4 | $2.0000 / $10.0000 |

Prices and listed precision come from OpenRouter's endpoint list for `moonshotai/kimi-k3.1-pro`, saved when the
questions were committed ([prices_snapshot.json](prices_snapshot.json)), except the baseline's, which is
Moonshot's own published price. "Listed precision" is what the provider
reports to OpenRouter. This audit does not verify it. G runs on the same backend as the baseline, so it checks
whether routing through OpenRouter changes anything.

### Why providers are named

The first three challenge files were made with `--anonymize`, which hides the provider fields in each response. But the
signed receipts also contain the router's billing fields, which include the exact per-token price. And the signed
settings name the API-key variables, which shows which calls went through OpenRouter. Those prices match exactly
one endpoint each, so A and B can be identified from the published files. Claiming an anonymity that doesn't hold
would be misleading, so all providers are named. A fix for this is planned in the tool for future audits.

### Results in brief

All 8 endpoints scored between 92 and 95 out of 100 in the official grading, and between 96 and 100 in the
comma-tolerant [re-grade](regrade.md). Relace (A) had the lowest re-graded score (96/100). It was also the only
provider with genuine errors outside the hardest questions: three of the four modular-exponent questions
(`math-08` to `math-10`; nobody missed `math-07`). The difference is within chance at this sample size. A
targeted follow-up audit is planned.

- **Speed:** the official API had the slowest time to first token (p95 25.3 s, against 5.2 to 8.0 s for the
  OpenRouter endpoints; p50 2.7 s, also the slowest). Its throughput was the second lowest (54.3 tokens/s), above
  only G, the same backend through OpenRouter (48.8 tokens/s).
- **Billing:** no endpoint billed meaningfully more tokens per character than the baseline. The highest were C and
  G at 1.00x. B and D billed about 13% fewer (0.87x).

## Timeline

The order matters: the questions and the grading code were fixed before any endpoint answered, and every answer
was locked before grading.

| Step | Signed at (UTC) | Public log entry (independent time) |
|---|---|---|
| 1. Questions and grader committed | 2026-11-29 14:42 | [Sigstore log 4179838330](https://search.sigstore.dev/?logIndex=4179838330) (logged 14:46) |
| 2. All calls made and sealed | 2026-11-29 15:43 | [Sigstore log 4180861289](https://search.sigstore.dev/?logIndex=4180861289) (logged 15:45) |
| 3. Graded | 2026-11-29 15:46 | after the seal |

The "signed at" times come from the auditor's own clock. The log times come from the public Sigstore
transparency log, which the auditor does not control. Both files are also timestamped in Bitcoin through
OpenTimestamps (the `.ots` files). Both proofs are confirmed in Bitcoin: block 978085 for the questions and
block 978090 for the seal.

**Auditor key** (Ed25519):

```
648e7fd35a4ff0f4e5649ebd27398d01b51e241876674b10faf931930831c90a
```

## Files

| File | What it is |
|---|---|
| `public/testset_commit.json` | Signed commitment to the 100 questions (a Merkle root), the grader's SHA-256, the settings, and a salted commitment to the provider list |
| `public/audit_seal.json` | Signed commitment to every call made (807 entries, including retries), sealed before grading |
| `public/*.bundle` | Sigstore signatures, tied to the auditor's identity and to the public log |
| `public/*.ots` | OpenTimestamps proofs |
| `public/log_refs.json` | Links to the two log entries |
| `prices_snapshot.json` | OpenRouter's public endpoint list and prices, saved at commit time |
| `challenges/*.json` | Four calls opened in full, with proofs back to both commitments |
| `report.md` | Official results |
| `regrade.md`, `regrade.py` | Secondary analysis (not official) |

## Verify it yourself

Run these from this folder (`audits/kimi-2026-12/`). Tools needed: Python 3.10+,
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/), and the OpenTimestamps client
(`pip install opentimestamps-client`).

**1. Install stc**

```
pip install git+https://github.com/rochmanofenna/committed-streams@v0.3.0
```

**2. Check each challenge file.** Each one proves that its question is one of the 100 committed at step 1, and that
its response is one of the calls sealed at step 2, signed by the auditor key above.

```
stc verify-challenge challenges/A_math-16_s0.json  --pubkey 648e7fd35a4ff0f4e5649ebd27398d01b51e241876674b10faf931930831c90a
stc verify-challenge challenges/A_math-18_s0.json  --pubkey 648e7fd35a4ff0f4e5649ebd27398d01b51e241876674b10faf931930831c90a
stc verify-challenge challenges/A_needle-18_s0.json --pubkey 648e7fd35a4ff0f4e5649ebd27398d01b51e241876674b10faf931930831c90a
stc verify-challenge challenges/B_math-14_s0.json  --pubkey 648e7fd35a4ff0f4e5649ebd27398d01b51e241876674b10faf931930831c90a
```

Each should print `VALID`. Add `--show` to see the revealed question and the full response.

**3. Check the Sigstore signatures.** These tie both commitments to the auditor's identity and to the public log.

```
cosign verify-blob --bundle public/testset_commit.json.bundle \
  --certificate-identity rochmanofenna@gmail.com \
  --certificate-oidc-issuer https://accounts.google.com public/testset_commit.json

cosign verify-blob --bundle public/audit_seal.json.bundle \
  --certificate-identity rochmanofenna@gmail.com \
  --certificate-oidc-issuer https://accounts.google.com public/audit_seal.json
```

Each should print `Verified OK`.

**4. Check that the files match the log entries.**

```
sha256sum public/testset_commit.json public/audit_seal.json
```

Expected values:

```
811f5ad21ae3361108732685a002dfe499829808b711968ffc50642ed2e1430d  public/testset_commit.json
8e4bc795c8b3a8163a835ce2b090c60eb6efe6094178f563ef4b6288007be7e7  public/audit_seal.json
```

Open the two log links above and compare each hash with the entry's "Hash" field. To check from the command line
instead:

```
for i in 4179838330 4180861289; do
  curl -s "https://rekor.sigstore.dev/api/v1/log/entries?logIndex=$i" | python3 -c 'import sys,json,base64; v=next(iter(json.load(sys.stdin).values())); print(json.loads(base64.b64decode(v["body"]))["spec"]["data"]["hash"]["value"])'
done
```

**5. Check the Bitcoin timestamps.**

```
ots info public/testset_commit.json.ots
ots upgrade public/testset_commit.json.ots
ots info public/audit_seal.json.ots
ots upgrade public/audit_seal.json.ots
```

`ots info` shows the proof and the file hash it covers, which should match step 4. `ots upgrade` fetches the
Bitcoin attestation and rewrites the `.ots` file in place. Bitcoin confirmation can take several hours. Until
then, `ots upgrade` reports "Pending confirmation in Bitcoin blockchain".

**6. (Optional) Check the grading code.** The grader's hash was committed at step 1. Check out the exact release
the audit used, then hash the grader:

```
git clone https://github.com/rochmanofenna/committed-streams
cd committed-streams
git checkout v0.3.0
sha256sum stc/graders.py
```

It should print `fefc9ae4585212b23d2d92c6aadd7c34f1a5180b0db00e15f06865a5a689ec8c`, the `grader_code_sha256`
value in `public/testset_commit.json`.

## What the four challenge files show

| File | What it shows |
|---|---|
| `A_math-16_s0.json` | Relace's (A) second genuine math error, on a question the baseline answered correctly. Opened without anonymization, so the provider fields are visible. |
| `A_math-18_s0.json` | A genuine wrong answer by A, on a question the baseline answered correctly. |
| `A_needle-18_s0.json` | A long-context success by A: one fact found in a document of about 71,000 tokens. |
| `B_math-14_s0.json` | A correct answer by B that the official grader marked wrong, because it wrote the number with a comma. This is the case [regrade.md](regrade.md) is about. |

## What is deliberately not published, and why

- **The other 96 questions and their answers.** If they were public, an endpoint could be tuned or cached for
  them, and they couldn't be reused for future audits. The commitment at step 1 proves they existed, unchanged,
  before any call, and any one of them can be revealed later as a challenge.
- **Raw transcripts of the other calls.** They contain the hidden questions. Each one is sealed at step 2 and can
  be opened as a challenge file like the four here.
