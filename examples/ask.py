"""Send one agent task through a running stc proxy and print the receipts.

    python examples/ask.py "Refund order 123 please"
    python examples/ask.py "Can I get a refund?" --no-tools
    python examples/ask.py "Refund order 7" --run run-1 --model mock-reasoner

If the model calls a tool, the tool runs locally (a fake refund) and its
result is sent back, so one task can span several linked steps. Reads the
proxy key from STC_PROXY_API_KEY.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import uuid

import httpx

TOOLS = [{"type": "function", "function": {"name": "issue_refund", "description": "Refund an order",
          "parameters": {"type": "object", "properties": {"order_id": {"type": "string"},
                                                          "amount": {"type": "number"}}}}}]


def run_tool(name: str, arguments: str) -> str:
    args = json.loads(arguments or "{}")
    return f"{name} ok: order {args.get('order_id')} refunded ${args.get('amount', 0):.2f}"


def main() -> int:
    p = argparse.ArgumentParser(description="Run one agent task through the stc proxy.")
    p.add_argument("message", help="what the customer says")
    p.add_argument("--run", default=None, help="run id linking the steps (default: random)")
    p.add_argument("--model", default="mock-model-1")
    p.add_argument("--no-tools", action="store_true", help="plain chat, no tool calls")
    p.add_argument("--proxy", default="http://127.0.0.1:8080")
    p.add_argument("--max-steps", type=int, default=5)
    args = p.parse_args()

    run_id = args.run or f"run-{uuid.uuid4().hex[:8]}"
    key = os.environ.get("STC_PROXY_API_KEY")
    headers = {"x-stc-run-id": run_id} | ({"authorization": f"Bearer {key}"} if key else {})
    messages: list[dict] = [{"role": "user", "content": args.message}]
    print(f"run: {run_id}")

    with httpx.Client(base_url=args.proxy.rstrip("/"), headers=headers, timeout=60) as client:
        for _ in range(args.max_steps):
            body: dict = {"model": args.model, "messages": messages}
            if not args.no_tools:
                body["tools"] = TOOLS
            r = client.post("/v1/chat/completions", json=body)
            if r.status_code != 200:
                print(f"error {r.status_code}: {r.text}", file=sys.stderr)
                return 1
            data = r.json()
            receipt = data["x_stc_receipt"]
            msg = data["choices"][0]["message"]
            print(f"\nstep {receipt['step']}  stream_id: {receipt['stream_id']}")

            tool_calls = msg.get("tool_calls") or []
            if msg.get("content"):
                print(f"  model: {msg['content']}")
            if not tool_calls:
                break
            messages.append({"role": "assistant", "content": msg.get("content"), "tool_calls": tool_calls})
            for tc in tool_calls:
                fn = tc["function"]
                result = run_tool(fn["name"], fn["arguments"])
                print(f"  tool call: {fn['name']}({fn['arguments']})")
                print(f"  tool result: {result}")
                messages.append({"role": "tool", "tool_call_id": tc["id"], "content": result})

    print(f"\nnext:  stc leaves --id <stream_id>")
    print(f"       stc run {run_id} --out run.json && stc verify-run run.json --pubkey <key>")
    return 0


if __name__ == "__main__":
    sys.exit(main())
