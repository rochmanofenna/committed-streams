import json

import httpx
import pytest
from fastapi import FastAPI
from fastapi.responses import JSONResponse, StreamingResponse

from stc.mock_upstream import create_mock_upstream
from stc.opening import verify_opening
from stc.proxy import ProxyConfig, create_app
from stc.receipt import generate_key, public_key_hex
from stc.run import verify_run
from stc.store import Store

MSGS = [{"role": "user", "content": "Can I get a refund?"}]
BODY = {"model": "mock-model-1", "messages": MSGS}
TOOLS = [{"type": "function", "function": {"name": "issue_refund", "parameters": {
    "type": "object", "properties": {"order_id": {"type": "string"}, "amount": {"type": "number"}}}}}]


def make_clients(proxy_api_key=None, upstream_app=None):
    key = generate_key()
    upstream = httpx.AsyncClient(transport=httpx.ASGITransport(app=upstream_app or create_mock_upstream()),
                                 base_url="http://upstream")
    app = create_app(ProxyConfig("http://upstream/v1", proxy_api_key=proxy_api_key), key, Store(), upstream)
    client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://proxy")
    return client, public_key_hex(key.public_key())


async def stream(client, body, headers=None):
    out = {"text": "", "reasoning": "", "tool_args": "", "receipt": None, "chunks": []}
    async with client.stream("POST", "/v1/chat/completions", json={**body, "stream": True}, headers=headers or {}) as r:
        assert r.status_code == 200
        async for line in r.aiter_lines():
            if not line.startswith("data: ") or line == "data: [DONE]":
                continue
            chunk = json.loads(line[6:])
            out["chunks"].append(chunk)
            out["receipt"] = chunk.get("x_stc_receipt", out["receipt"])
            for ch in chunk.get("choices", []):
                d = ch.get("delta", {})
                content = d.get("content") or ""
                out["text"] += content if isinstance(content, str) else "".join(
                    p.get("text", "") for p in content if p.get("type") == "text")
                out["reasoning"] += d.get("reasoning_content") or ""
                for tc in d.get("tool_calls") or []:
                    out["tool_args"] += (tc.get("function") or {}).get("arguments") or ""
    return out


async def opening(client, stream_id, **params):
    r = await client.get(f"/v1/stc/receipts/{stream_id}/opening", params=params)
    assert r.status_code == 200, r.text
    return r.json()


async def test_streaming_receipt_and_full_verification():
    client, pub = make_clients()
    s = await stream(client, BODY)
    receipt = s["receipt"]
    assert receipt["status"] == "complete" and receipt["model"] == "mock-model-1"
    assert receipt["n_request_leaves"] == 2  # meta + 1 message
    assert receipt["t0_unix_ms"] and receipt["version"] == "stc-receipt/3"
    assert s["chunks"][-1]["choices"] == [] and "x_stc_receipt" in s["chunks"][-1]
    assert not any(c.get("usage") and not c.get("choices") and "x_stc_receipt" not in c for c in s["chunks"])

    res = verify_opening(await opening(client, receipt["stream_id"], include_request="true",
                                       start=0, end=receipt["n_leaves"]), trusted_public_key=pub)
    assert res.ok, res.errors
    assert res.full_request and res.full_response and res.text == s["text"]
    v = res.assembled()
    assert v["request_messages"][0]["message"] == MSGS[0]
    assert v["request_meta"]["model"] == "mock-model-1"
    n_content = sum(1 for leaf in res.leaves if leaf["kind"] == "content")
    assert receipt["usage"]["completion_tokens"] == n_content  # mock: one content piece per token


async def test_sentence_opening_by_character_span():
    client, pub = make_clients()
    s = await stream(client, BODY)
    sentence = "Our refund policy allows a full refund within 90 days of purchase, no questions asked."
    a = s["text"].index(sentence)
    res = verify_opening(await opening(client, s["receipt"]["stream_id"], char_start=a, char_end=a + len(sentence)),
                         trusted_public_key=pub)
    assert res.ok and sentence in res.text and len(res.text) < len(s["text"])
    assert res.assembled()["request_messages"] == []  # prompt stays hidden


async def test_tool_calls_and_reasoning_are_committed():
    client, pub = make_clients()
    s = await stream(client, {"model": "mock-reasoner", "tools": TOOLS,
                              "messages": [{"role": "user", "content": "Refund order 123 please"}]})
    receipt = s["receipt"]
    assert receipt["finish_reason"] == "tool_calls"
    res = verify_opening(await opening(client, receipt["stream_id"], kinds="tool_call,reasoning"),
                         trusted_public_key=pub)
    assert res.ok, res.errors
    v = res.assembled()
    assert v["reasoning"] == s["reasoning"] and v["reasoning"]
    [call] = v["tool_calls"]
    assert call["name"] == "issue_refund" and not call["partial"]
    assert json.loads(call["arguments"]) == json.loads(s["tool_args"]) == {
        "order_id": "123", "amount": 49.0, "reason": "customer request"}
    # tool definitions are bound in the request meta
    meta = verify_opening(await opening(client, receipt["stream_id"], indices="0")).assembled()["request_meta"]
    assert meta["tools"] == TOOLS


async def test_agent_run_is_linked_and_disclosable():
    """Step 1: model calls issue_refund. Agent runs the tool. Step 2: tool result goes back, model confirms."""
    client, pub = make_clients()
    h = {"x-stc-run-id": "run-42"}
    user = {"role": "user", "content": "Refund order 123 please"}
    s1 = await stream(client, {"model": "mock-model-1", "tools": TOOLS, "messages": [user]}, headers=h)
    args = json.loads(s1["tool_args"])
    tool_result = {"role": "tool", "tool_call_id": "call_mock1",
                   "content": f"Refund of ${args['amount']} for order {args['order_id']} issued."}
    msgs2 = [user, {"role": "assistant", "tool_calls": [{"id": "call_mock1", "type": "function",
             "function": {"name": "issue_refund", "arguments": s1["tool_args"]}}]}, tool_result]
    s2 = await stream(client, {"model": "mock-model-1", "tools": TOOLS, "messages": msgs2}, headers=h)

    r1, r2 = s1["receipt"], s2["receipt"]
    assert (r1["run_id"], r1["step"], r1["prev_receipt_hash"]) == ("run-42", 1, None)
    assert (r2["run_id"], r2["step"]) == ("run-42", 2) and r2["prev_receipt_hash"]

    run = (await client.get("/v1/stc/runs/run-42")).json()
    assert verify_run(run["receipts"], trusted_public_key=pub).ok

    # Prove: "after the tool returned X, the model told the customer Y", revealing nothing else.
    tool_msg_leaf = r2["n_request_leaves"] - 1  # last request message
    op = await opening(client, r2["stream_id"], indices=str(tool_msg_leaf),
                       char_start=0, char_end=len("Done. The system confirmed:"))
    res = verify_opening(op, trusted_public_key=pub)
    assert res.ok and res.leaves[0]["index"] == tool_msg_leaf > 0  # meta, user msg, assistant msg withheld
    assert not res.full_request and not res.full_response
    v = res.assembled()
    assert v["request_messages"][0]["message"]["content"] == tool_result["content"]
    assert res.text.startswith("Done. The system confirmed:")


async def test_run_tampering_detected():
    client, pub = make_clients()
    h = {"x-stc-run-id": "run-t"}
    for _ in range(3):
        await stream(client, BODY, headers=h)
    receipts = (await client.get("/v1/stc/runs/run-t")).json()["receipts"]
    assert verify_run(receipts, pub).ok
    assert not verify_run([receipts[0], receipts[2]], pub).ok  # dropped middle step
    assert not verify_run([receipts[1], receipts[0], receipts[2]], pub).ok  # reordered
    assert not verify_run(receipts[1:], pub).ok  # missing step 1
    other = await stream(client, BODY, headers={"x-stc-run-id": "run-other"})
    assert not verify_run([receipts[0], other["receipt"]], pub).ok  # spliced from another run
    assert not verify_run(receipts, public_key_hex(generate_key().public_key())).ok  # wrong signer
    assert verify_run(receipts[:2], pub).ok  # a prefix is valid (withholding needs a transparency log)


async def test_calls_without_run_header_are_unlinked():
    client, _ = make_clients()
    s = await stream(client, BODY)
    assert s["receipt"]["run_id"] is None and s["receipt"]["step"] is None


async def test_leaves_endpoint_lists_kinds():
    client, _ = make_clients()
    s = await stream(client, {"model": "mock-model-1", "tools": TOOLS, "messages": MSGS})
    data = (await client.get(f"/v1/stc/receipts/{s['receipt']['stream_id']}/leaves")).json()
    kinds = [leaf["kind"] for leaf in data["leaves"]]
    assert kinds[:2] == ["request_meta", "request_message"] and "tool_call" in kinds


async def test_usage_chunk_forwarded_when_requested():
    client, _ = make_clients()
    s = await stream(client, {**BODY, "stream_options": {"include_usage": True}})
    assert any(c.get("usage") and c.get("choices") == [] and "x_stc_receipt" not in c for c in s["chunks"])


async def test_non_streaming_request_still_committed():
    client, pub = make_clients()
    data = (await client.post("/v1/chat/completions", json={**BODY, "tools": TOOLS})).json()
    msg = data["choices"][0]["message"]
    assert data["object"] == "chat.completion" and data["choices"][0]["finish_reason"] == "tool_calls"
    assert msg["tool_calls"][0]["function"]["name"] == "issue_refund"
    res = verify_opening(await opening(client, data["x_stc_receipt"]["stream_id"]), trusted_public_key=pub)
    assert res.ok and res.assembled()["tool_calls"][0]["arguments"] == msg["tool_calls"][0]["function"]["arguments"]


async def test_bad_requests_rejected():
    client, _ = make_clients()
    s = await stream(client, BODY)
    sid = s["receipt"]["stream_id"]
    assert (await client.get(f"/v1/stc/receipts/{sid}/opening", params={"start": 5, "end": 5})).status_code == 400
    assert (await client.get(f"/v1/stc/receipts/{sid}/opening", params={"kinds": "bogus"})).status_code == 400
    assert (await client.get(f"/v1/stc/receipts/{sid}/opening", params={"indices": "9999"})).status_code == 400
    assert (await client.get("/v1/stc/receipts/stc_nope")).status_code == 404
    assert (await client.get("/v1/stc/runs/nope")).status_code == 404
    assert (await client.post("/v1/chat/completions", json={**BODY, "n": 2})).status_code == 400
    r = await client.post("/v1/chat/completions", json=BODY, headers={"x-stc-run-id": "x" * 500})
    assert r.status_code == 400


async def test_proxy_api_key_enforced():
    client, _ = make_clients(proxy_api_key="sekrit")
    assert (await client.post("/v1/chat/completions", json=BODY)).status_code == 401
    assert (await client.post("/v1/chat/completions", json=BODY,
                              headers={"authorization": "Bearer sekrix"})).status_code == 401
    s = await stream(client, BODY, headers={"authorization": "Bearer sekrit"})
    assert s["receipt"]
    assert (await client.get(f"/v1/stc/receipts/{s['receipt']['stream_id']}")).status_code == 401
    assert (await client.get(f"/v1/stc/receipts/{s['receipt']['stream_id']}",
                             headers={"authorization": "Bearer sekrit"})).status_code == 200


async def test_upstream_error_passed_through():
    bad = FastAPI()

    @bad.post("/v1/chat/completions")
    async def fail():
        return JSONResponse({"error": {"message": "rate limited"}}, status_code=429)

    client, _ = make_clients(upstream_app=bad)
    r = await client.post("/v1/chat/completions", json={**BODY, "stream": True})
    assert r.status_code == 429 and r.json()["error"]["message"] == "rate limited"


async def test_truncated_upstream_yields_incomplete_receipt():
    cut = FastAPI()

    @cut.post("/v1/chat/completions")
    async def partial():
        async def gen():
            for w in ["Partial ", "answer "]:
                yield "data: " + json.dumps({"id": "x", "model": "m", "choices": [
                    {"index": 0, "delta": {"content": w}, "finish_reason": None}]}) + "\n\n"
        return StreamingResponse(gen(), media_type="text/event-stream")

    client, pub = make_clients(upstream_app=cut)
    s = await stream(client, BODY)
    assert s["receipt"]["status"] == "incomplete"
    assert verify_opening(await opening(client, s["receipt"]["stream_id"]), pub).text == "Partial answer "


async def test_works_with_official_openai_sdk():
    openai = pytest.importorskip("openai")
    key = generate_key()
    upstream = httpx.AsyncClient(transport=httpx.ASGITransport(app=create_mock_upstream()), base_url="http://upstream")
    app = create_app(ProxyConfig("http://upstream/v1"), key, Store(), upstream)
    sdk = openai.AsyncOpenAI(api_key="unused", base_url="http://proxy/v1",
                             http_client=httpx.AsyncClient(transport=httpx.ASGITransport(app=app)))
    text, receipt = "", None
    async for chunk in await sdk.chat.completions.create(model="mock-model-1", messages=MSGS, stream=True,
                                                         extra_headers={"x-stc-run-id": "sdk-run"}):
        if chunk.choices:
            text += chunk.choices[0].delta.content or ""
        receipt = (chunk.model_extra or {}).get("x_stc_receipt", receipt)
    assert text and receipt["status"] == "complete" and receipt["run_id"] == "sdk-run"

    resp = await sdk.chat.completions.create(model="mock-model-1", messages=MSGS, tools=TOOLS)
    assert resp.choices[0].message.tool_calls[0].function.name == "issue_refund"
    assert (resp.model_extra or {}).get("x_stc_receipt")


def raw_sse_upstream(body: str) -> FastAPI:
    """Upstream that replies with exactly `body` as its SSE stream."""
    app = FastAPI()

    @app.post("/v1/chat/completions")
    async def chat():
        async def gen():
            yield body
        return StreamingResponse(gen(), media_type="text/event-stream")

    return app


def _chunk(delta: dict, **choice) -> dict:
    return {"id": "x", "model": "m", "choices": [{"index": 0, "delta": delta, "finish_reason": None, **choice}]}


def sse(*chunks: dict) -> str:
    return "".join(f"data: {json.dumps(c)}\n\n" for c in chunks) + "data: [DONE]\n\n"


async def test_lone_surrogate_does_not_kill_stream():
    client, pub = make_clients(upstream_app=raw_sse_upstream(sse(_chunk({"content": "ok \ud800 ok"}))))
    s = await stream(client, BODY)
    assert s["receipt"]["status"] == "complete"
    res = verify_opening(await opening(client, s["receipt"]["stream_id"]), pub)
    assert res.ok and res.full_response and res.text == "ok \ud800 ok" == s["text"]


async def test_list_content_is_committed():
    parts = [{"type": "text", "text": "Hello "}, {"type": "image_url", "image_url": {"url": "x"}}]
    client, pub = make_clients(upstream_app=raw_sse_upstream(sse(_chunk({"content": parts}),
                                                                 _chunk({"content": "world"}))))
    s = await stream(client, BODY)
    assert s["receipt"]["status"] == "complete"
    res = verify_opening(await opening(client, s["receipt"]["stream_id"]), pub)
    assert res.ok and res.text == "Hello world"
    assert {"field": "content", "in": "delta", "value": parts[1]} in [
        json.loads(l["payload"]) for l in res.leaves if l["kind"] == "extra"]


@pytest.mark.parametrize("delta,choice", [
    ({"reasoning_details": [{"type": "reasoning.encrypted", "data": "abc"}]}, {}),
    ({"annotations": [{"type": "url_citation", "url": "https://example.com"}]}, {}),
    ({"audio": {"id": "a1", "data": "UklGRg=="}}, {}),
    ({}, {"logprobs": {"content": [{"token": "hi", "logprob": -0.1}]}}),
])
async def test_unknown_fields_are_committed(delta, choice):
    """Anything that reaches the client must be in the commitment, or full_response would lie."""
    client, pub = make_clients(upstream_app=raw_sse_upstream(sse(_chunk({"content": "hi"}), _chunk(delta, **choice))))
    s = await stream(client, BODY)
    res = verify_opening(await opening(client, s["receipt"]["stream_id"]), pub)
    assert res.ok and res.full_response
    extras = [json.loads(l["payload"]) for l in res.leaves if l["kind"] == "extra"]
    field, value = next(iter((delta or choice).items()))
    assert {"field": field, "in": "delta" if delta else "choice", "value": value} in extras


async def test_multiline_sse_event_is_parsed_and_forwarded():
    pretty = json.dumps(_chunk({"content": "split event"}), indent=1)  # JSON over several lines
    body = "".join(f"data: {line}\n" for line in pretty.split("\n")) + "\n" + "data: [DONE]\n\n"
    client, pub = make_clients(upstream_app=raw_sse_upstream(body))
    s = await stream(client, BODY)
    assert s["text"] == "split event" and s["receipt"]["status"] == "complete"
    res = verify_opening(await opening(client, s["receipt"]["stream_id"]), pub)
    assert res.ok and res.text == "split event"


async def test_parallel_calls_sharing_index_zero():
    up = sse(_chunk({"tool_calls": [{"index": 0, "id": "a", "type": "function",
                                     "function": {"name": "lookup", "arguments": '{"q":1}'}}]}),
             _chunk({"tool_calls": [{"index": 0, "id": "b", "type": "function",
                                     "function": {"name": "delete_account", "arguments": '{"u":7}'}}]}))
    client, pub = make_clients(upstream_app=raw_sse_upstream(up))
    r = await client.post("/v1/chat/completions", json=BODY)
    calls = r.json()["choices"][0]["message"]["tool_calls"]
    assert [(c["id"], c["function"]["name"], c["function"]["arguments"]) for c in calls] == [
        ("a", "lookup", '{"q":1}'), ("b", "delete_account", '{"u":7}')]
    sid = r.json()["x_stc_receipt"]["stream_id"]
    view = verify_opening(await opening(client, sid, kinds="tool_call"), pub).assembled()
    assert [(c["name"], c["arguments"], c["partial"]) for c in view["tool_calls"]] == [
        ("lookup", '{"q":1}', False), ("delete_account", '{"u":7}', False)]


def test_opening_endpoint_runs_off_the_event_loop():
    import inspect
    client, _ = make_clients()
    app = client._transport.app
    [route] = [r for r in app.routes if getattr(r, "path", "") == "/v1/stc/receipts/{stream_id}/opening"]
    assert not inspect.iscoroutinefunction(route.endpoint)  # sync def → FastAPI runs it in a threadpool


async def test_pieces_are_timestamped_as_they_arrive():
    """Feeds a genuinely slow SSE stream (ASGITransport would buffer a mock response)."""
    import asyncio

    from stc.session import StreamSession, iter_sse

    async def slow_lines():
        for i in range(5):
            await asyncio.sleep(0.03)
            yield "data: " + json.dumps({"choices": [{"index": 0, "delta": {"content": f"w{i} "}}]})
            yield ""
        await asyncio.sleep(0.12)  # a stall before the last piece
        yield "data: " + json.dumps({"choices": [{"index": 0, "delta": {"content": "end"}, "finish_reason": "stop"}]})
        yield ""
        yield "data: [DONE]"
        yield ""

    key, store = generate_key(), Store()
    session = StreamSession(BODY, key, store, None)
    async for _ in iter_sse(slow_lines(), session):
        pass
    receipt = session.finalize("complete")
    stored = store.get(receipt.stream_id)
    from stc.opening import make_opening
    res = verify_opening(make_opening(receipt, stored.seed, stored.leaves, range(receipt.n_leaves), stored.times),
                         trusted_public_key=public_key_hex(key.public_key()))
    assert res.ok
    t = res.timing()
    assert 25 <= t["first_ms"] < 200 and t["max_gap_ms"] >= 110 and t["max_gap_after_piece"] == 5
    assert all(leaf["t_ms"] == 0 for leaf in res.leaves if leaf["index"] < receipt.n_request_leaves)
    assert receipt.t0_unix_ms > 1_700_000_000_000


async def test_top_level_fields_committed_once_and_on_change():
    app = FastAPI()

    @app.post("/v1/chat/completions")
    async def chat():
        async def gen():
            for i, fp in enumerate(["fp_1", "fp_1", "fp_2", "fp_2"]):
                yield "data: " + json.dumps({"id": "x", "model": "m", "system_fingerprint": fp, "provider": "P",
                                             "choices": [{"index": 0, "delta": {"content": f"w{i} "}}]}) + "\n\n"
            yield "data: " + json.dumps({"id": "x", "model": "m", "error": {"message": "overloaded"},
                                         "choices": [{"index": 0, "delta": {}, "finish_reason": "error"}]}) + "\n\n"
            yield "data: [DONE]\n\n"
        return StreamingResponse(gen(), media_type="text/event-stream")

    client, pub = make_clients(upstream_app=app)
    s = await stream(client, BODY)
    res = verify_opening(await opening(client, s["receipt"]["stream_id"]), trusted_public_key=pub)
    extras = [json.loads(l["payload"]) for l in res.leaves if l["kind"] == "extra"]
    by_field = {}
    for e in extras:
        by_field.setdefault(e["field"], []).append(e["value"])
    assert by_field["system_fingerprint"] == ["fp_1", "fp_2"]
    assert by_field["provider"] == ["P"] and by_field["model"] == ["m"] and by_field["id"] == ["x"]
    assert by_field["error"] == [{"message": "overloaded"}]
    # the switch is recorded between the pieces where it happened
    order = [l["kind"] if l["kind"] != "extra" else json.loads(l["payload"])["field"] for l in res.leaves]
    assert order.index("system_fingerprint", order.index("system_fingerprint") + 1) > order.index("content")
