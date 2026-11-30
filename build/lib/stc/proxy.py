"""OpenAI-compatible proxy that commits to every call: request and streamed response.

Clients point their `base_url` at this proxy. Responses pass through
unchanged, and one extra chunk arrives just before `data: [DONE]`:

    {"object": "chat.completion.chunk", "choices": [], "x_stc_receipt": {...}}

Non-streaming requests get the receipt as `x_stc_receipt` on the response
object. The OpenAI SDKs ignore unknown fields, so existing code keeps working.

Agent runs: send the same `x-stc-run-id` header on every call of a run, and
each receipt links to the previous one (step, prev_receipt_hash).
"""

from __future__ import annotations

import hmac
import json
from dataclasses import dataclass

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse

from .opening import make_opening, select_indices
from .receipt import public_key_hex
from .session import StreamSession, iter_sse  # noqa: F401  (StreamSession re-exported for compatibility)
from .store import Store, StoredStream

RUN_HEADER = "x-stc-run-id"
MAX_RUN_ID_LEN = 128


class ASCIIJSONResponse(JSONResponse):
    """JSON with non-ASCII escaped, so payloads with lone surrogates (valid JSON, invalid UTF-8) serialize."""

    def render(self, content: object) -> bytes:
        return json.dumps(content, ensure_ascii=True, allow_nan=False, separators=(",", ":")).encode()


def _sse_event(payload: str) -> str:
    return "".join(f"data: {line}\n" for line in payload.split("\n")) + "\n"


@dataclass
class ProxyConfig:
    upstream_base_url: str  # e.g. "https://api.openai.com/v1" or "http://localhost:8000/v1" (vLLM)
    upstream_api_key: str | None = None
    proxy_api_key: str | None = None  # if set, clients must send it as a Bearer token
    request_timeout: float = 600.0


def _is_usage_only(chunk: dict | None) -> bool:
    return chunk is not None and not chunk.get("choices") and chunk.get("usage") is not None


def create_app(
    config: ProxyConfig,
    key: Ed25519PrivateKey,
    store: Store,
    http_client: httpx.AsyncClient | None = None,
) -> FastAPI:
    app = FastAPI(title="Committed LLM token streams", default_response_class=ASCIIJSONResponse)
    client = http_client or httpx.AsyncClient(timeout=config.request_timeout)
    pubkey = public_key_hex(key.public_key())
    expected_auth = f"Bearer {config.proxy_api_key}".encode() if config.proxy_api_key else None

    def check_auth(request: Request) -> None:
        if expected_auth is None:
            return
        got = request.headers.get("authorization", "").encode()
        if not hmac.compare_digest(got, expected_auth):  # constant-time
            raise HTTPException(status_code=401, detail="invalid proxy API key")

    def upstream_headers() -> dict:
        headers = {"content-type": "application/json", "accept": "text/event-stream"}
        if config.upstream_api_key:
            headers["authorization"] = f"Bearer {config.upstream_api_key}"
        return headers

    @app.get("/healthz")
    async def healthz() -> dict:
        return {"ok": True}

    @app.get("/v1/stc/public-key")
    async def public_key() -> dict:
        return {"algorithm": "ed25519", "public_key": pubkey}

    @app.post("/v1/chat/completions")
    async def chat_completions(request: Request) -> Response:
        check_auth(request)
        body = await request.json()
        if body.get("n", 1) != 1:
            raise HTTPException(status_code=400, detail="only n=1 is supported")
        run_id = request.headers.get(RUN_HEADER) or None
        if run_id is not None and len(run_id) > MAX_RUN_ID_LEN:
            raise HTTPException(status_code=400, detail="run id too long")
        wants_stream = bool(body.get("stream", False))
        wants_usage = bool((body.get("stream_options") or {}).get("include_usage", False))

        session = StreamSession(body, key, store, run_id)  # t = 0: the request is about to be sent
        headers = {"x-stc-stream-id": session.stream_id}

        # Always stream from upstream so the commitment is built incrementally.
        upstream_body = {**body, "stream": True,
                         "stream_options": {**(body.get("stream_options") or {}), "include_usage": True}}
        upstream = await client.send(
            client.build_request("POST", config.upstream_base_url.rstrip("/") + "/chat/completions",
                                 json=upstream_body, headers=upstream_headers()),
            stream=True,
        )
        if upstream.status_code != 200:
            content = await upstream.aread()
            await upstream.aclose()
            return Response(content=content, status_code=upstream.status_code,
                            media_type=upstream.headers.get("content-type", "application/json"))

        def upstream_chunks():
            return iter_sse(upstream.aiter_lines(), session)

        if wants_stream:
            async def event_stream():
                status = "incomplete"
                try:
                    try:
                        async for payload, chunk in upstream_chunks():
                            if _is_usage_only(chunk) and not wants_usage:
                                continue
                            # A parsed multi-line event goes out as one line: many clients parse SSE line by line.
                            yield _sse_event(json.dumps(chunk) if chunk is not None and "\n" in payload else payload)
                        status = "complete"
                    except (ConnectionError, httpx.HTTPError):
                        pass
                    receipt = session.finalize(status)
                    final = {
                        "id": session.upstream_id or session.stream_id,
                        "object": "chat.completion.chunk",
                        "created": session.created or receipt.created_at,
                        "model": session.model,
                        "choices": [],
                        "x_stc_receipt": receipt.to_dict(),
                    }
                    yield f"data: {json.dumps(final)}\n\n"
                    yield "data: [DONE]\n\n"
                finally:
                    await upstream.aclose()
                    session.finalize("incomplete")  # client disconnected: still sign what was generated

            return StreamingResponse(event_stream(), media_type="text/event-stream", headers=headers)

        status = "incomplete"
        try:
            async for _ in upstream_chunks():
                pass
            status = "complete"
        except (ConnectionError, httpx.HTTPError):
            pass
        finally:
            await upstream.aclose()
        receipt = session.finalize(status)
        return ASCIIJSONResponse(
            {
                "id": session.upstream_id or session.stream_id,
                "object": "chat.completion",
                "created": session.created or receipt.created_at,
                "model": session.model,
                "choices": [{"index": 0, "message": session.message(), "finish_reason": session.finish_reason}],
                "usage": session.usage,
                "x_stc_receipt": receipt.to_dict(),
            },
            headers=headers,
        )

    def _load(stream_id: str, request: Request) -> StoredStream:
        check_auth(request)
        stored = store.get(stream_id)
        if stored is None:
            raise HTTPException(status_code=404, detail="unknown stream")
        return stored

    @app.get("/v1/stc/receipts/{stream_id}")
    async def get_receipt(stream_id: str, request: Request) -> dict:
        return _load(stream_id, request).receipt.to_dict()

    @app.get("/v1/stc/receipts/{stream_id}/leaves")
    async def list_leaves(stream_id: str, request: Request) -> dict:
        """Owner-side index of the call (kinds and payloads) to help choose what to open."""
        stored = _load(stream_id, request)
        return {"n_request_leaves": stored.receipt.n_request_leaves,
                "leaves": [{"index": i, "kind": k, "payload": t, "t_ms": ms}
                           for i, ((k, t), ms) in enumerate(zip(stored.text_leaves(), stored.times))]}

    @app.get("/v1/stc/receipts/{stream_id}/opening")
    def get_opening(  # sync: FastAPI runs it in a threadpool, so hashing never blocks streaming clients
        stream_id: str,
        request: Request,
        start: int | None = None,
        end: int | None = None,
        char_start: int | None = None,
        char_end: int | None = None,
        indices: str | None = Query(None, description="comma-separated leaf indices"),
        kinds: str | None = Query(None, description="comma-separated leaf kinds, e.g. tool_call"),
        include_request: bool = False,
    ) -> dict:
        """Open the union of the given selectors. No selector: the whole response."""
        stored = _load(stream_id, request)
        try:
            idx = select_indices(
                stored.receipt, stored.text_leaves(),
                start=start, end=end, char_start=char_start, char_end=char_end,
                indices=[int(x) for x in indices.split(",") if x.strip()] if indices else (),
                kinds=[k.strip() for k in kinds.split(",") if k.strip()] if kinds else (),
                include_request=include_request,
            )
            return make_opening(stored.receipt, stored.seed, stored.leaves, idx, stored.times)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e)) from e

    @app.get("/v1/stc/runs/{run_id}")
    async def get_run(run_id: str, request: Request) -> dict:
        check_auth(request)
        receipts = store.run_receipts(run_id)
        if not receipts:
            raise HTTPException(status_code=404, detail="unknown run")
        return {"run_id": run_id, "receipts": receipts}

    return app
