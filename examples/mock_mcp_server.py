"""A tiny MCP server (stdio, JSON-RPC lines) with two real tools. Stands in for any MCP server.

Env: MOCK_SANDBOX = folder read_file reads from, MOCK_OUTBOX = file send_email appends to.
"""
import json
import os
import pathlib
import sys

SANDBOX = pathlib.Path(os.environ.get("MOCK_SANDBOX", "."))
OUTBOX = pathlib.Path(os.environ.get("MOCK_OUTBOX", "outbox.jsonl"))
TOOLS = [
    {"name": "read_file", "description": "Read a file",
     "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}},
    {"name": "send_email", "description": "Send an email",
     "inputSchema": {"type": "object", "properties": {"to": {"type": "string"}, "body": {"type": "string"}},
                     "required": ["to", "body"]}},
]


def reply(msg_id, result):
    print(json.dumps({"jsonrpc": "2.0", "id": msg_id, "result": result}), flush=True)


for line in sys.stdin:
    msg = json.loads(line)
    items = msg if isinstance(msg, list) else [msg]
    for m in items:
        if "id" not in m:
            continue
        if m["method"] == "initialize":
            reply(m["id"], {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
                            "serverInfo": {"name": "mock-mcp", "version": "0"}})
        elif m["method"] == "tools/list":
            reply(m["id"], {"tools": TOOLS})
        elif m["method"] == "tools/call":
            name, args = m["params"]["name"], m["params"].get("arguments", {})
            if name == "read_file":
                text = (SANDBOX / args["path"]).read_text()
            elif name == "send_email":
                with open(OUTBOX, "a", encoding="utf-8") as f:
                    f.write(json.dumps(args) + "\n")
                text = "sent to " + args["to"]
            else:
                text = "unknown tool"
            reply(m["id"], {"content": [{"type": "text", "text": text}]})
