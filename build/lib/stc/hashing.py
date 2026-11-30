"""Hash primitives: domain-separated, typed leaf hashes; node hashes; salts.

Leaves are salted so a sibling hash in an opening can't be inverted by brute
force. LLM output is low-entropy, so an unsalted H(index || text) would leak
every unopened position.

Leaves are typed, so a tool call can never be passed off as model text (or
the reverse): the kind is hashed into the leaf.
"""

from __future__ import annotations

import hashlib
import hmac

DOMAIN = b"stc/v3"
LEAF_PREFIX = b"\x00"  # RFC 6962 leaf prefix
NODE_PREFIX = b"\x01"  # RFC 6962 interior-node prefix
SALT_LEN = 16
EMPTY_ROOT = hashlib.sha256(b"").digest()  # RFC 6962 hash of the empty tree

# Request side (committed before any output is generated)
REQUEST_META = "request_meta"  # model, tools, sampling params: everything except messages
REQUEST_MESSAGE = "request_message"  # one leaf per input message (incl. tool results fed back)
# Response side (committed as it streams)
CONTENT = "content"
REASONING = "reasoning"
REFUSAL = "refusal"
TOOL_CALL = "tool_call"  # one leaf per streamed tool-call delta (canonical JSON)
TOOL_CALL_ASSEMBLED = "tool_call_assembled"  # the complete call, committed at the end of the stream
EXTRA = "extra"  # any other non-empty field the client received: {"field", "in", "value"}

REQUEST_KINDS = (REQUEST_META, REQUEST_MESSAGE)
RESPONSE_KINDS = (CONTENT, REASONING, REFUSAL, TOOL_CALL, TOOL_CALL_ASSEMBLED, EXTRA)
KINDS = REQUEST_KINDS + RESPONSE_KINDS  # leaves of a committed LLM call

# Audit trees (stc.audit): not valid inside a call
AUDIT_ITEM = "audit_item"  # one hidden test item
AUDIT_ENTRY = "audit_entry"  # one (provider, item, sample, attempt) -> receipt_hash record
AUDIT_KINDS = (AUDIT_ITEM, AUDIT_ENTRY)
ALL_KINDS = KINDS + AUDIT_KINDS
MAX_T_MS = (1 << 63) - 1


def encode_text(s: str) -> bytes:
    """Leaf payload bytes for a string. Lone surrogates (valid in JSON, not in UTF-8) are kept."""
    return s.encode("utf-8", errors="surrogatepass")


def decode_text(b: bytes) -> str:
    return b.decode("utf-8", errors="surrogatepass")


def leaf_inner(salt: bytes, data: bytes) -> bytes:
    """H("stc-inner" || salt || len(data) || data): hides the payload; revealed alone in a redacted opening."""
    if len(salt) != SALT_LEN:
        raise ValueError(f"salt must be {SALT_LEN} bytes")
    return hashlib.sha256(b"stc-inner" + salt + len(data).to_bytes(4, "big") + data).digest()


def leaf_hash_from_inner(index: int, kind: str, t_ms: int, inner: bytes) -> bytes:
    """H(0x00 || domain || len(kind) || kind || index || t_ms || inner).

    `t_ms` is milliseconds since the call started (when the request was sent).
    Kind, position and time sit outside `inner`, so an opening can redact a
    piece's content while still proving what kind of piece it was and when it
    arrived.
    """
    if kind not in ALL_KINDS:
        raise ValueError(f"unknown leaf kind {kind!r}")
    if not isinstance(t_ms, int) or isinstance(t_ms, bool) or not 0 <= t_ms <= MAX_T_MS:
        raise ValueError("t_ms must be a non-negative integer")
    if len(inner) != 32:
        raise ValueError("inner hash must be 32 bytes")
    k = kind.encode()
    return hashlib.sha256(
        LEAF_PREFIX + DOMAIN + len(k).to_bytes(1, "big") + k + index.to_bytes(8, "big") + t_ms.to_bytes(8, "big") + inner
    ).digest()


def leaf_hash(index: int, salt: bytes, kind: str, data: bytes, t_ms: int = 0) -> bytes:
    return leaf_hash_from_inner(index, kind, t_ms, leaf_inner(salt, data))


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(NODE_PREFIX + left + right).digest()


def derive_salt(seed: bytes, index: int) -> bytes:
    """Per-leaf salt derived from a per-stream secret seed; revealed only for opened leaves."""
    return hmac.new(seed, b"stc-leaf-salt" + index.to_bytes(8, "big"), hashlib.sha256).digest()[:SALT_LEN]
