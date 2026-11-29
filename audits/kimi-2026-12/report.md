# Audit report: kimi-k3.1-pro-vendor-audit-2026-12

Providers: baseline = Moonshot (official API), A = Relace, B = Wafer US, C = Decart, D = Morph, E = Together, F = Modal, G = Moonshot AI via OpenRouter ([details](README.md#providers)).

- Test set: 100 hidden items, committed 2026-11-29T14:42:25Z ([log entry](https://search.sigstore.dev/?logIndex=4179838330))
- Calls sealed 2026-11-29T15:43:56Z ([log entry](https://search.sigstore.dev/?logIndex=4180861289)), graded 2026-11-29T15:46:18Z
- `testset_root` 9678181f9ae662e03f0f65e26702c17b2f3b65cb2386ba6c9b54b38465cd89d9
- `audit_root` 86ce49bcf4b6b00ffdfe5cc07cf919805af77e96b301688f2a127a41f11aa202
- Auditor key `648e7fd35a4ff0f4e5649ebd27398d01b51e241876674b10faf931930831c90a`
- Baseline: **baseline**. Providers are labeled; differences are measurements against the baseline, not proof of substitution.

## Summary

| Provider | Accuracy (95% CI) | Truncated | Errors | First token p50 / p95 | Tokens/s p50 | Billing vs baseline |
|---|---|---|---|---|---|---|
| baseline (baseline) | 92.0% (86.0%–97.0%) | 0.0% | 0.0% | 2.7s / 25.3s | 54.3 | – |
| A | 93.0% (88.0%–98.0%) | 0.0% | 0.0% | 1.4s / 8.0s | 240.2 | 0.99× |
| B | 94.0% (89.0%–98.0%) | 0.0% | 0.0% | 1.2s / 6.5s | 205.9 | 0.87× |
| C | 95.0% (90.0%–99.0%) | 0.0% | 0.0% | 2.3s / 7.4s | 124.4 | 1.00× |
| D | 93.0% (87.0%–98.0%) | 0.0% | 0.0% | 1.7s / 6.3s | 121.8 | 0.87× |
| E | 95.0% (90.0%–99.0%) | 0.0% | 0.0% | 1.7s / 6.8s | 88.2 | 0.99× |
| F | 95.0% (90.0%–99.0%) | 0.0% | 0.0% | 1.2s / 5.2s | 183.8 | 0.97× |
| G | 93.0% (87.0%–98.0%) | 0.0% | 0.0% | 2.5s / 7.4s | 48.8 | 1.00× |

## Accuracy by category

| Provider | long_context | long_output | math | tool_call |
|---|---|---|---|---|
| baseline | 100.0% | 100.0% | 77.1% | 100.0% |
| A | 100.0% | 100.0% | 80.0% | 100.0% |
| B | 100.0% | 100.0% | 82.9% | 100.0% |
| C | 100.0% | 100.0% | 85.7% | 100.0% |
| D | 100.0% | 100.0% | 80.0% | 100.0% |
| E | 100.0% | 100.0% | 85.7% | 100.0% |
| F | 100.0% | 100.0% | 85.7% | 100.0% |
| G | 100.0% | 100.0% | 80.0% | 100.0% |

## Flagged calls (candidates for a public challenge)

- **A** `math-18` (sample 0): failed where baseline passed (expected '20546' near the end) (billed 178 tokens for 571 chars)
- **A** `math-14` (sample 0): failed where baseline passed (expected '98280' near the end) (billed 190 tokens for 490 chars)
- **A** `math-16` (sample 0): failed where baseline passed (expected [hidden] near the end) (billed 174 tokens for 520 chars)
- **B** `math-14` (sample 0): failed where baseline passed (expected '98280' near the end) (billed 253 tokens for 686 chars)
- **C** `math-27` (sample 0): failed where baseline passed (expected [hidden] near the end) (billed 218 tokens for 572 chars)
- **C** `math-14` (sample 0): failed where baseline passed (expected '98280' near the end) (billed 252 tokens for 637 chars)
- **D** `math-14` (sample 0): failed where baseline passed (expected '98280' near the end) (billed 331 tokens for 933 chars)
- **E** `math-27` (sample 0): failed where baseline passed (expected [hidden] near the end) (billed 405 tokens for 867 chars)
- **F** `math-14` (sample 0): failed where baseline passed (expected '98280' near the end) (billed 151 tokens for 413 chars)
- **G** `math-27` (sample 0): failed where baseline passed (expected [hidden] near the end) (billed 263 tokens for 640 chars)
- **G** `math-10` (sample 0): failed where baseline passed (expected [hidden] near the end) (billed 1112 tokens for 2521 chars)

## Verify a result yourself

Each challenge file reveals one test item and one provider's full response, with proofs back to both published roots. Everything else stays hidden.

```
pip install git+https://github.com/rochmanofenna/committed-streams
stc verify-challenge <file> --pubkey 648e7fd35a4ff0f4e5649ebd27398d01b51e241876674b10faf931930831c90a
```
