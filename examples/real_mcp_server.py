"""A server built with the official MCP Python SDK (pip install mcp). Needs MOCK_SANDBOX / MOCK_OUTBOX."""
import json
import os
import pathlib

try:
    from mcp.server.mcpserver import MCPServer as FastMCP      # mcp 2.x
except ImportError:
    from mcp.server.fastmcp import FastMCP                     # mcp 1.x

SANDBOX = pathlib.Path(os.environ.get("MOCK_SANDBOX", "."))
OUTBOX = pathlib.Path(os.environ.get("MOCK_OUTBOX", "outbox.jsonl"))
app = FastMCP("real-mail")


@app.tool()
def read_file(path: str) -> str:
    """Read a file from the sandbox."""
    return (SANDBOX / path).read_text()


@app.tool()
def send_email(to: str, body: str) -> str:
    """Send an email (appends to the outbox file)."""
    with open(OUTBOX, "a", encoding="utf-8") as f:
        f.write(json.dumps({"to": to, "body": body}) + "\n")
    return "sent to " + to


if __name__ == "__main__":
    app.run()
