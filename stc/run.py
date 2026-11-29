"""Linked runs: every LLM call in an agent run commits to the previous call's
receipt, so the run is one signed sequence that can't be reordered, spliced,
or have a step silently dropped from the middle."""

from __future__ import annotations

from dataclasses import dataclass, field

from .receipt import Receipt, receipt_hash


@dataclass
class RunVerification:
    ok: bool
    errors: list[str] = field(default_factory=list)
    run_id: str | None = None
    steps: int = 0


def verify_run(receipts: list[dict], trusted_public_key: str | None = None) -> RunVerification:
    """Check a run's receipts: valid signatures, one run_id, steps 1..k, unbroken hash links.

    Note: this proves the prefix 1..k is intact. Whether a step k+1 exists and was withheld
    can only be settled by a transparency log of receipts (roadmap).
    """
    if not receipts:
        return RunVerification(False, ["no receipts"])
    errors: list[str] = []
    parsed: list[Receipt] = []
    for d in receipts:
        try:
            parsed.append(Receipt.from_dict(d))
        except TypeError as e:
            return RunVerification(False, [f"malformed receipt: {e}"])

    run_id = parsed[0].run_id
    if run_id is None:
        errors.append("receipts are not part of a run")
    prev_hash = None
    for expected_step, r in enumerate(parsed, start=1):
        tag = f"step {r.step} ({r.stream_id})"
        if not r.verify_signature(trusted_public_key):
            errors.append(f"{tag}: signature invalid or untrusted signer")
        if r.run_id != run_id:
            errors.append(f"{tag}: belongs to run {r.run_id!r}, expected {run_id!r}")
        if r.step != expected_step:
            errors.append(f"{tag}: expected step {expected_step}")
        if r.prev_receipt_hash != prev_hash:
            errors.append(f"{tag}: does not link to the previous step")
        prev_hash = receipt_hash(r)
    return RunVerification(not errors, errors, run_id, len(parsed))
