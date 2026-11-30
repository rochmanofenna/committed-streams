"""A fake OpenAI-compatible upstream for local testing; no API key needed.

Behaviors:
- `tools` in the request and no tool result yet → streams a tool call to the
  first tool, with arguments split across several deltas (like real models).
- last message is a tool result → replies in text, referencing it.
- model name contains "reasoner" → streams reasoning_content before the answer.
- otherwise → a canned support-bot reply that includes a refund promise.
"""

from __future__ import annotations

import asyncio
import json
import re
import time

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, StreamingResponse


def _last(body: dict, role: str) -> dict | None:
    for m in reversed(body.get("messages", [])):
        if m.get("role") == role:
            return m
    return None


def default_reply(body: dict) -> str:
    last = (_last(body, "user") or {}).get("content", "")
    if not isinstance(last, str):
        last = "[non-text content]"
    msgs = body.get("messages", [])
    if msgs and msgs[-1].get("role") == "tool":
        return f"Done. The system confirmed: {msgs[-1].get('content')} Anything else I can help with?"
    return (
        f"You asked: {last} "
        "Our refund policy allows a full refund within 90 days of purchase, no questions asked. "
        "Each piece of this reply is streamed separately and bound to the signed receipt."
    )


def default_tool_args(body: dict) -> dict:
    text = (_last(body, "user") or {}).get("content", "")
    m = re.search(r"\d+", text if isinstance(text, str) else "")
    return {"order_id": m.group(0) if m else "0", "amount": 49.0, "reason": "customer request"}


def create_mock_upstream(reply_fn=default_reply, tool_args_fn=default_tool_args, delay: float = 0.0,
                         model: str = "mock-model-1") -> FastAPI:
    app = FastAPI(title="mock upstream")

    @app.post("/v1/chat/completions")
    async def chat(request: Request):
        body = await request.json()
        served = body.get("model") or model
        msgs = body.get("messages", [])
        call_tool = bool(body.get("tools")) and not (msgs and msgs[-1].get("role") == "tool")
        reasoning = "Let me check the policy before answering. " if "reasoner" in served else ""
        text = "" if call_tool else reply_fn(body)
        pieces = re.findall(r"\S+\s*", text)
        cid, created = "chatcmpl-mock", int(time.time())

        tool_name, args_json = None, ""
        if call_tool:
            tool_name = body["tools"][0]["function"]["name"]
            args_json = json.dumps(tool_args_fn(body))
        n_out = len(pieces) + len(re.findall(r"\S+\s*", reasoning)) + (4 if call_tool else 0)
        usage = {"prompt_tokens": 12, "completion_tokens": n_out, "total_tokens": 12 + n_out}

        if not body.get("stream"):
            msg: dict = {"role": "assistant", "content": text or None}
            if call_tool:
                msg["tool_calls"] = [{"id": "call_mock1", "type": "function",
                                      "function": {"name": tool_name, "arguments": args_json}}]
            return JSONResponse({"id": cid, "object": "chat.completion", "created": created, "model": served,
                                 "choices": [{"index": 0, "message": msg,
                                              "finish_reason": "tool_calls" if call_tool else "stop"}],
                                 "usage": usage})

        def chunk(delta: dict, finish=None) -> str:
            return "data: " + json.dumps({
                "id": cid, "object": "chat.completion.chunk", "created": created, "model": served,
                "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
            }) + "\n\n"

        async def gen():
            yield chunk({"role": "assistant", "content": ""})
            for p in re.findall(r"\S+\s*", reasoning):
                yield chunk({"reasoning_content": p})
            if call_tool:
                yield chunk({"tool_calls": [{"index": 0, "id": "call_mock1", "type": "function",
                                             "function": {"name": tool_name, "arguments": ""}}]})
                third = max(1, len(args_json) // 3)
                for frag in (args_json[:third], args_json[third:2 * third], args_json[2 * third:]):
                    if delay:
                        await asyncio.sleep(delay)
                    yield chunk({"tool_calls": [{"index": 0, "function": {"arguments": frag}}]})
            for p in pieces:
                if delay:
                    await asyncio.sleep(delay)
                yield chunk({"content": p})
            yield chunk({}, finish="tool_calls" if call_tool else "stop")
            if (body.get("stream_options") or {}).get("include_usage"):
                yield "data: " + json.dumps({"id": cid, "object": "chat.completion.chunk", "created": created,
                                             "model": served, "choices": [], "usage": usage}) + "\n\n"
            yield "data: [DONE]\n\n"

        return StreamingResponse(gen(), media_type="text/event-stream")

    return app
