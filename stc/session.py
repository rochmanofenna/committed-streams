"""Committing one LLM call as it streams, independent of any web server.

Used by the proxy (stc.proxy) and by the audit runner (stc.audit).
"""

from __future__ import annotations

import json
import secrets
import time
from collections.abc import AsyncIterator

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .committer import Leaf, StreamCommitter
from .hashing import (
    CONTENT,
    EXTRA,
    REASONING,
    REFUSAL,
    REQUEST_MESSAGE,
    REQUEST_META,
    TOOL_CALL,
    TOOL_CALL_ASSEMBLED,
    decode_text,
    encode_text,
)
from .opening import assemble, group_tool_call_deltas
from .receipt import Receipt, canonical_json
from .store import Store, StoredStream

HANDLED_DELTA_FIELDS = {"role", "content", "reasoning_content", "reasoning", "refusal", "tool_calls", "function_call"}
HANDLED_CHOICE_FIELDS = {"index", "delta", "finish_reason"}
# Top-level chunk fields that carry no evidence (constant per stream, or shown elsewhere).
SKIPPED_CHUNK_FIELDS = {"choices", "object", "created"}


def _is_empty(v: object) -> bool:
    return v is None or v == "" or v == [] or v == {}


class StreamSession:
    """Commits one call: request leaves up front, response leaves as they stream.

    Every leaf is timestamped with milliseconds since the request was sent
    (all leaves from one chunk share the chunk's arrival time). Top-level chunk
    fields such as `model`, `system_fingerprint`, `provider`, `error`, `id` and
    `usage` are committed when they first appear and again whenever they change,
    so a mid-stream switch is recorded at the position it happened.
    """

    def __init__(self, request_body: dict, key: Ed25519PrivateKey, store: Store, run_id: str | None,
                 keep_requested_model: bool = False) -> None:
        """`keep_requested_model`: put the requested model name in the receipt instead of the one upstream
        reports (the reported one is still committed as an `extra` piece). Audits use this so a published
        receipt doesn't reveal which provider served it."""
        self.stream_id = "stc_" + secrets.token_urlsafe(16)
        self.model = request_body.get("model", "")
        self.keep_requested_model = keep_requested_model
        self.run_id = run_id
        self.committer = StreamCommitter()
        self.leaves: list[Leaf] = []
        self.times: list[int] = []
        self.finish_reason: str | None = None
        self.usage: dict | None = None
        self.upstream_id: str | None = None
        self.created: int | None = None
        self.receipt: Receipt | None = None
        self._tool_deltas: list[tuple[int, dict]] = []  # (leaf index, delta), for the assembled calls
        self._top: dict[str, object] = {}  # last committed value of each top-level chunk field
        self._key = key
        self._store = store
        self._t0_ns = time.monotonic_ns()
        self.t0_unix_ms = time.time_ns() // 1_000_000
        self._t = 0

        # The request is committed before any output exists (t = 0).
        self._add(REQUEST_META, canonical_json({k: v for k, v in request_body.items() if k != "messages"}))
        for m in request_body.get("messages") or []:
            self._add(REQUEST_MESSAGE, canonical_json(m))
        self.n_request = len(self.leaves)

    # ---- low level -------------------------------------------------------
    def now_ms(self) -> int:
        return (time.monotonic_ns() - self._t0_ns) // 1_000_000

    def _add(self, kind: str, data: bytes) -> None:
        self.committer.update(kind, data, self._t)
        self.leaves.append((kind, data))
        self.times.append(self._t)

    def _extra(self, field: str, where: str, value: object) -> None:
        self._add(EXTRA, canonical_json({"field": field, "in": where, "value": value}))

    def _text(self, kind: str, field: str, value: object) -> None:
        """Commit a text field. Content may also arrive as a list of parts; non-text parts become extras."""
        if isinstance(value, str):
            if value:
                self._add(kind, encode_text(value))
        elif isinstance(value, list) and kind == CONTENT:
            for part in value:
                if isinstance(part, dict) and part.get("type") == "text" and isinstance(part.get("text"), str):
                    self._text(kind, field, part["text"])
                elif not _is_empty(part):
                    self._extra(field, "delta", part)
        elif not _is_empty(value):
            self._extra(field, "delta", value)

    def _tool_call(self, tc: object) -> None:
        if isinstance(tc, dict):
            self._tool_deltas.append((len(self.leaves), tc))
        self._add(TOOL_CALL, canonical_json(tc))

    # ---- ingestion ---------------------------------------------------------
    def ingest(self, chunk: dict) -> None:
        """Commit everything in choice 0 that reaches the client; unrecognized fields become `extra` leaves."""
        self._t = self.now_ms()
        self.upstream_id = self.upstream_id or chunk.get("id")
        self.created = self.created or chunk.get("created")
        if chunk.get("model") and not self.keep_requested_model:
            self.model = chunk["model"]  # what upstream *says* it served; see README trust model
        if chunk.get("usage"):
            self.usage = chunk["usage"]
        for k, v in chunk.items():
            if k in SKIPPED_CHUNK_FIELDS or _is_empty(v):
                continue
            if k not in self._top or self._top[k] != v:
                self._top[k] = v
                self._extra(k, "chunk", v)
        for choice in chunk.get("choices") or []:
            if not isinstance(choice, dict) or choice.get("index", 0) != 0:
                continue
            delta = choice.get("delta") or {}
            rc, r = delta.get("reasoning_content"), delta.get("reasoning")
            self._text(REASONING, "reasoning_content", rc)
            if r != rc:  # some servers send both names with the same text
                self._text(REASONING, "reasoning", r)
            self._text(CONTENT, "content", delta.get("content"))
            self._text(REFUSAL, "refusal", delta.get("refusal"))
            tool_calls = delta.get("tool_calls")
            if isinstance(tool_calls, list):
                for tc in tool_calls:
                    self._tool_call(tc)
            elif not _is_empty(tool_calls):
                self._extra("tool_calls", "delta", tool_calls)
            if delta.get("function_call"):  # legacy function calling
                self._tool_call({"index": 0, "function": delta["function_call"]})
            for k, v in delta.items():
                if k not in HANDLED_DELTA_FIELDS and not _is_empty(v):
                    self._extra(k, "delta", v)
            for k, v in choice.items():
                if k not in HANDLED_CHOICE_FIELDS and not _is_empty(v):
                    self._extra(k, "choice", v)
            if choice.get("finish_reason"):
                self.finish_reason = choice["finish_reason"]

    def ingest_unparsed(self, payload: str) -> None:
        """An SSE event that isn't JSON is still forwarded, so it is committed too."""
        self._t = self.now_ms()
        self._extra("unparsed_event", "stream", payload)

    def record_http_error(self, status: int, body: str) -> None:
        """A non-200 upstream response, committed so failed attempts are part of the record."""
        self._t = self.now_ms()
        self._extra("http_error", "response", {"status": status, "body": body[:4000]})

    def record_error(self, message: str) -> None:
        """A transport failure (timeout, connection reset), committed for the same reason."""
        self._t = self.now_ms()
        self._extra("transport_error", "response", message[:4000])

    # ---- finish ------------------------------------------------------------
    def finalize(self, status: str) -> Receipt:
        if self.receipt is not None:
            return self.receipt
        self._t = max(self.now_ms(), self.times[-1] if self.times else 0)
        for call in group_tool_call_deltas(self._tool_deltas):
            self._add(TOOL_CALL_ASSEMBLED, canonical_json(call))

        def build(step: int | None, prev: str | None) -> StoredStream:
            r = Receipt(
                stream_id=self.stream_id,
                model=self.model,
                n_request_leaves=self.n_request,
                n_leaves=self.committer.n,
                root=self.committer.root().hex(),
                status=status,
                finish_reason=self.finish_reason,
                usage=self.usage,
                created_at=int(time.time()),
                run_id=self.run_id,
                step=step,
                prev_receipt_hash=prev,
                t0_unix_ms=self.t0_unix_ms,
            ).sign(self._key)
            return StoredStream(r, self.committer.seed, self.leaves, self.times)

        if self.run_id is None:
            stored = build(None, None)
            self._store.put(stored)
        else:
            stored = self._store.put_linked(self.run_id, build)
        self.receipt = stored.receipt
        return self.receipt

    def message(self) -> dict:
        """Assembled assistant message for non-streaming responses."""
        view = assemble([{"index": i, "kind": k, "payload": decode_text(d)} for i, (k, d) in enumerate(self.leaves)])
        msg: dict = {"role": "assistant", "content": view["content"] or None}
        if view["reasoning"]:
            msg["reasoning_content"] = view["reasoning"]
        if view["refusal"]:
            msg["refusal"] = view["refusal"]
        if view["tool_calls"]:
            msg["tool_calls"] = [
                {"id": c["id"], "type": "function", "function": {"name": c["name"], "arguments": c["arguments"]}}
                for c in view["tool_calls"]
            ]
        return msg


# ---- SSE parsing (shared by proxy and audit runner) ---------------------------

def parse_event(data_lines: list[str]) -> list[tuple[str, dict | None]]:
    """One SSE event's data lines -> [(payload, chunk or None if not JSON)]."""
    payload = "\n".join(data_lines)
    try:
        return [(payload, json.loads(payload))]
    except json.JSONDecodeError:
        pass
    if len(data_lines) > 1:  # tolerate servers that omit the blank line between events
        try:
            return [(line, json.loads(line)) for line in data_lines]
        except json.JSONDecodeError:
            pass
    return [(payload, None)]


async def iter_sse(lines: AsyncIterator[str], session: StreamSession) -> AsyncIterator[tuple[str, dict | None]]:
    """Parse an SSE line stream, committing each event to `session`.

    Yields (raw_payload, parsed_chunk or None). Returns normally only on `[DONE]`;
    raises ConnectionError if the stream ends without it.
    """
    data_lines: list[str] = []
    async for line in lines:
        if line:
            field_name, _, value = line.partition(":")
            if field_name == "data":
                data_lines.append(value[1:] if value.startswith(" ") else value)
            continue  # comments (":...") and event/id/retry fields carry no content
        if not data_lines:
            continue
        events, data_lines = parse_event(data_lines), []
        for payload, chunk in events:
            if payload.strip() == "[DONE]":
                return
            if chunk is None:
                session.ingest_unparsed(payload)
            else:
                session.ingest(chunk)
            yield payload, chunk
    if data_lines:  # final event without a trailing blank line
        for payload, chunk in parse_event(data_lines):
            if payload.strip() == "[DONE]":
                return
            if chunk is None:
                session.ingest_unparsed(payload)
            else:
                session.ingest(chunk)
            yield payload, chunk
    raise ConnectionError("upstream stream ended without [DONE]")
