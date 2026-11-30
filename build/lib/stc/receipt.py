"""Signed receipts: the public, compact commitment to one LLM call."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

RECEIPT_VERSION = "stc-receipt/3"


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8", errors="surrogatepass")


@dataclass
class Receipt:
    """Leaves [0, n_request_leaves) are the request; [n_request_leaves, n_leaves) the response."""

    stream_id: str
    model: str
    n_request_leaves: int
    n_leaves: int
    root: str  # hex
    status: str  # "complete" | "incomplete"
    finish_reason: str | None
    usage: dict | None
    created_at: int
    run_id: str | None = None  # agent run this call belongs to
    step: int | None = None  # 1-based position within the run
    prev_receipt_hash: str | None = None  # receipt_hash of step - 1 (None for step 1)
    t0_unix_ms: int | None = None  # wall-clock time the request was sent; leaf t_ms are offsets from it
    public_key: str = ""  # hex, raw Ed25519
    signature: str = ""  # hex
    version: str = RECEIPT_VERSION
    leaf_unit: str = "typed_delta"
    extra: dict = field(default_factory=dict)

    def signed_body(self) -> bytes:
        body = asdict(self)
        body.pop("signature")
        return canonical_json(body)

    def sign(self, key: Ed25519PrivateKey) -> "Receipt":
        self.public_key = public_key_hex(key.public_key())
        self.signature = key.sign(self.signed_body()).hex()
        return self

    def verify_signature(self, trusted_public_key: str | None = None) -> bool:
        if trusted_public_key is not None and trusted_public_key.lower() != self.public_key.lower():
            return False
        try:
            pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(self.public_key))
            pub.verify(bytes.fromhex(self.signature), self.signed_body())
            return True
        except (InvalidSignature, ValueError):
            return False

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Receipt":
        return cls(**d)


def receipt_hash(receipt: Receipt | dict) -> str:
    """Hash of the full signed receipt; what the next step in a run links to."""
    d = receipt.to_dict() if isinstance(receipt, Receipt) else receipt
    return hashlib.sha256(b"stc-receipt-link" + canonical_json(d)).hexdigest()


def public_key_hex(pub: Ed25519PublicKey) -> str:
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def generate_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def save_key(key: Ed25519PrivateKey, path: str | Path) -> None:
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    Path(path).write_bytes(pem)
    Path(path).chmod(0o600)


def load_key(path: str | Path) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("expected an Ed25519 private key")
    return key
