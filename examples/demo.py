"""End-to-end demo, all in-process: no ports, no API keys.

    python examples/demo.py

A two-step support-agent run through the committing proxy:
  step 1  customer asks for a refund → model calls issue_refund(order 123)
          (the agent executes the tool locally)
  step 2  tool result goes back → model confirms to the customer

Then three proofs a third party can check offline:
  A. the exact tool call the model made in step 1 (nothing else revealed)
  B. "the tool returned X, then the model told the customer Y" (step 2, non-contiguous)
  C. the run is intact: steps linked, in order, nothing spliced or dropped
and three forgeries that fail.
"""

import asyncio
import copy
import json

import httpx

from stc.mock_upstream import create_mock_upstream
from stc.opening import verify_opening
from stc.proxy import ProxyConfig, create_app
from stc.receipt import generate_key
from stc.run import verify_run
from stc.store import Store

TOOLS = [{"type": "function", "function": {"name": "issue_refund", "description": "Refund an order",
          "parameters": {"type": "object", "properties": {"order_id": {"type": "string"},
                                                          "amount": {"type": "number"}}}}}]


async def call(client, body, run_id):
    out = {"text": "", "args": "", "receipt": None}
    async with client.stream("POST", "/v1/chat/completions", json={**body, "stream": True},
                             headers={"x-stc-run-id": run_id}) as r:
        async for line in r.aiter_lines():
            if not line.startswith("data: ") or line == "data: [DONE]":
                continue
            chunk = json.loads(line[6:])
            out["receipt"] = chunk.get("x_stc_receipt", out["receipt"])
            for ch in chunk.get("choices", []):
                d = ch.get("delta", {})
                out["text"] += d.get("content") or ""
                for tc in d.get("tool_calls") or []:
                    out["args"] += (tc.get("function") or {}).get("arguments") or ""
    return out


def show(label, res):
    v = res.assembled()
    print(f"  {label}: ok={res.ok}" + (f"  errors={res.errors}" if not res.ok else ""))
    if not res.ok:
        return
    r = res.receipt
    print(f"     run {r.run_id} step {r.step}, opened {len(res.leaves)}/{r.n_leaves} leaves"
          + (f", withheld {res.gaps}" if res.gaps else ""))
    for m in v["request_messages"]:
        print(f"     request msg [{m['message']['role']}]: {m['message'].get('content')!r}")
    for c in v["tool_calls"]:
        print(f"     tool call: {c['name']}({c['arguments']})")
    if v["content"]:
        print(f"     model said: {v['content']!r}")


async def main() -> None:
    key = generate_key()
    upstream = httpx.AsyncClient(transport=httpx.ASGITransport(app=create_mock_upstream()), base_url="http://upstream")
    app = create_app(ProxyConfig(upstream_base_url="http://upstream/v1"), key, Store(), upstream)
    proxy = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://proxy")
    pub = (await proxy.get("/v1/stc/public-key")).json()["public_key"]
    run = "run-demo-1"

    # ---- the agent run ----
    user = {"role": "user", "content": "Hi, please refund order 123, it arrived broken."}
    s1 = await call(proxy, {"model": "mock-model-1", "tools": TOOLS, "messages": [user]}, run)
    args = json.loads(s1["args"])
    print(f"step 1: model called issue_refund({s1['args']})")

    tool_result = f"Refund of ${args['amount']:.2f} for order {args['order_id']} issued (ref RF-7781)."
    print(f"        agent executed tool → {tool_result!r}")
    msgs = [user,
            {"role": "assistant", "tool_calls": [{"id": "call_mock1", "type": "function",
             "function": {"name": "issue_refund", "arguments": s1["args"]}}]},
            {"role": "tool", "tool_call_id": "call_mock1", "content": tool_result}]
    s2 = await call(proxy, {"model": "mock-model-1", "tools": TOOLS, "messages": msgs}, run)
    print(f"step 2: model replied {s2['text']!r}\n")
    r1, r2 = s1["receipt"], s2["receipt"]

    async def opening(sid, **params):
        return (await proxy.get(f"/v1/stc/receipts/{sid}/opening", params=params)).json()

    # ---- proofs ----
    print("PROOFS (verified offline against the pinned provider key)")
    a = await opening(r1["stream_id"], kinds="tool_call")
    show("A. step-1 tool call only", verify_opening(a, pub))

    tool_leaf = r2["n_request_leaves"] - 1
    end = s2["text"].index("issued") + len("issued")
    b = await opening(r2["stream_id"], indices=str(tool_leaf), char_start=0, char_end=end)
    show("B. tool result → model's reply to customer", verify_opening(b, pub))

    receipts = (await proxy.get(f"/v1/stc/runs/{run}")).json()["receipts"]
    rv = verify_run(receipts, pub)
    print(f"  C. run chain: ok={rv.ok}, steps 1..{rv.steps} linked\n")

    # ---- forgeries ----
    print("FORGERIES")
    fa = copy.deepcopy(a)
    for leaf in fa["leaves"]:
        leaf["payload"] = leaf["payload"].replace("123", "999")
    print(f"  claim refund was for order 999   → ok={verify_opening(fa, pub).ok}")
    fb = copy.deepcopy(b)
    fb["leaves"][0]["kind"] = "content"  # pass the tool's output off as something the model said
    print(f"  relabel tool output as model text → ok={verify_opening(fb, pub).ok}")
    print(f"  reorder the run's steps          → ok={verify_run(receipts[::-1], pub).ok}")


if __name__ == "__main__":
    asyncio.run(main())
