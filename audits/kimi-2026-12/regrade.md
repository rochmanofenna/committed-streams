# Secondary analysis: re-grade accepting thousands separators

**This is not the official result.** The official results are the ones in [report.md](report.md). They were
graded by the grader code whose SHA-256 (`fefc9ae4…`) was committed with the test set, before any call was made.

The official grader looks for the exact expected number near the end of each math answer. It rejected 39 answers
that gave the right number with thousands separators, such as "98,280" instead of "98280" (one used the LaTeX form
"98{,}280"). This re-grade changes only that one rule. Everything else is the same as the official grading.

## Math (out of 35)

| Endpoint | Official | Re-graded |
|---|---|---|
| A | 28 | 31 |
| B | 29 | 35 |
| C | 30 | 35 |
| D | 28 | 34 |
| E | 30 | 34 |
| F | 30 | 34 |
| G | 28 | 33 |
| baseline | 27 | 33 |

## Overall (out of 100)

| A | B | C | D | E | F | G | baseline |
|---|---|---|---|---|---|---|---|
| 96 | 100 | 100 | 99 | 99 | 99 | 98 | 98 |

## What this means

- 11 genuine errors remain across all endpoints, mostly on 3 of the 4 modular-exponent questions.
- The remaining differences between endpoints (0 to 4 questions out of 100) are within chance at this sample
  size. They are not evidence that any endpoint is better or worse than another.

## Reproducing

[regrade.py](regrade.py) recomputes these numbers. It needs the auditor's private audit folder, which holds the
hidden questions and the full transcripts:

```
python regrade.py <private-audit-folder>
```

The script contains no questions, answers or provider names. It reads them from the private folder at run time
and prints only per-endpoint counts. One question from this re-grade is public: `challenges/B_math-14_s0.json`
is an answer written with a comma that the official grader marked wrong.
