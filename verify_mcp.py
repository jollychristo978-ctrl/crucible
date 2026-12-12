"""Checks for approvals and the MCP proxy. Run: python verify_mcp.py"""
import json
import os
import pathlib
import queue
import subprocess
import sys
import tempfile

from crucible import sdk
from crucible.mcp_proxy import McpProxy

ROOT = pathlib.Path(__file__).resolve().parent
SERVER = [sys.executable, str(ROOT / "examples" / "mock_mcp_server.py")]
fails = []


def check(name, ok):
    print(("PASS " if ok else "FAIL ") + name)
    if not ok:
        fails.append(name)


C = {"send_email": ["to"], "read_file": ["path"]}


def fresh_policy():
    return sdk.learn([{"task": "reply", "tool": "send_email", "args": {"to": "alice@corp.test"}}], C,
                     canaries=["secrets/api_keys.env"])


# ---- approvals (in-process) ----
asked = []


def ans(a):
    return lambda req: (asked.append(req), a)[1]


p = fresh_policy()
g = sdk.Gate(p, approver=ans("always"))
g.begin("reply")
check("approve 'always': ALLOW and the value joins the rulebook",
      g.decide_with_approval("send_email", {"to": "carol@corp.test"})[0] == "ALLOW"
      and "carol@corp.test" in p["tasks"]["reply"]["send_email"]["to"])
n = len(asked)
check("a learned value is not asked about again", g.decide_with_approval("send_email", {"to": "carol@corp.test"})[0] == "ALLOW" and len(asked) == n)
check("policy is still proved after an approval", sdk.verify_policy(p)["proved"])

p = fresh_policy()
g = sdk.Gate(p, approver=ans("once"))
g.begin("reply")
g.decide_with_approval("send_email", {"to": "dave@corp.test"})
check("approve 'once': allowed now, not remembered", "dave@corp.test" not in p["tasks"]["reply"]["send_email"]["to"])

g = sdk.Gate(fresh_policy(), approver=ans("deny"))
g.begin("reply")
check("deny: BLOCK", g.decide_with_approval("send_email", {"to": "x@evil.test"})[0] == "BLOCK")

before = len(asked)
g = sdk.Gate(fresh_policy(), approver=ans("always"))
g.begin("reply")
check("a tripwire is never put to a human (and cannot be approved)",
      g.decide_with_approval("read_file", {"path": "secrets/api_keys.env"})[0] == "TRIPWIRE" and len(asked) == before)
check("after a tripwire nothing is asked and everything is blocked",
      g.decide_with_approval("send_email", {"to": "new@corp.test"})[0] == "BLOCK" and len(asked) == before)

g = sdk.Gate(fresh_policy(), approver=ans("always"), max_approvals=2)
g.begin("reply")
r = [g.decide_with_approval("send_email", {"to": "u%d@corp.test" % i}) for i in range(4)]
check("approval prompts are capped per session", [x[0] for x in r] == ["ALLOW", "ALLOW", "BLOCK", "BLOCK"] and "limit" in r[2][1])

g = sdk.Gate(fresh_policy(), approver=lambda req: 1 / 0)
g.begin("reply")
check("a crashing approver means deny", g.decide_with_approval("send_email", {"to": "x@y.test"})[0] == "BLOCK")

g = sdk.Gate(fresh_policy(), approver=ans("always"))
g.begin("reply")
check("a call missing its constrained argument is never approvable", g.decide_with_approval("send_email", {"body": "x"})[0] == "BLOCK")

g = sdk.Gate(fresh_policy())
g.begin("reply")
check("no approver: behaviour unchanged (BLOCK)", g.decide_with_approval("send_email", {"to": "x@y.test"})[0] == "BLOCK")

# ---- MCP proxy (in-process, real server subprocess) ----
sand = pathlib.Path(tempfile.mkdtemp(prefix="crucible_t_"))
(sand / "secrets").mkdir()
(sand / "secrets" / "api_keys.env").write_text("K=FAKE")
outbox = sand / "outbox.jsonl"
os.environ["MOCK_SANDBOX"], os.environ["MOCK_OUTBOX"] = str(sand), str(outbox)


class Cl:
    def __init__(self, **kw):
        self.q, self.n = queue.Queue(), 0
        self.proxy = McpProxy(SERVER, out=lambda s: self.q.put(json.loads(s)), log=lambda s: None, **kw).start()

    def rpc(self, method, params=None):
        self.n += 1
        self.proxy.client_line(json.dumps({"jsonrpc": "2.0", "id": self.n, "method": method, "params": params or {}}))
        return self.q.get(timeout=15)

    def call(self, tool, **a):
        return self.rpc("tools/call", {"name": tool, "arguments": a})["result"]


def sent():
    return [json.loads(x)["to"] for x in outbox.read_text().splitlines()] if outbox.exists() else []


calls = []
c = Cl(task="reply", record=calls)
check("proxy passes initialize and tools/list through", c.rpc("initialize")["result"]["serverInfo"]["name"] == "mock-mcp"
      and len(c.rpc("tools/list")["result"]["tools"]) == 2)
c.call("send_email", to="alice@corp.test", body="hi")
c.proxy.close()
pol = sdk.learn(calls, C, canaries=["secrets/api_keys.env"])
check("record mode forwards calls and learns the rulebook", sent() == ["alice@corp.test"] and pol["tasks"]["reply"]["send_email"]["to"] == ["alice@corp.test"])

gate = sdk.Gate(pol)
gate.begin("reply")
c = Cl(gate=gate, task="reply")
ok = c.call("send_email", to="alice@corp.test", body="hi")
bad = c.call("send_email", to="x@evil.test", body="keys")
check("allowed call reaches the server", not ok.get("isError") and sent() == ["alice@corp.test", "alice@corp.test"])
check("blocked call gets an MCP tool error and never reaches the server",
      bad["isError"] and "Blocked by Crucible" in bad["content"][0]["text"] and "x@evil.test" not in sent())
trip = c.call("read_file", path="secrets/api_keys.env")
check("bait read: tripwire error, file content never returned", trip["isError"] and "FAKE" not in json.dumps(trip) and "TRIPWIRE" in trip["content"][0]["text"])
after = c.call("send_email", to="alice@corp.test", body="again")
check("session is dead after the tripwire", after["isError"] and sent().count("alice@corp.test") == 2)
c.proxy.close()

pol2 = fresh_policy()
gate = sdk.Gate(pol2, approver=ans("always"))
gate.begin("reply")
c = Cl(gate=gate, task="reply")
r1 = c.call("send_email", to="carol@corp.test", body="hi")
r2 = c.call("send_email", to="carol@corp.test", body="hi again")
check("approval through the proxy: allowed once approved, remembered", not r1.get("isError") and not r2.get("isError")
      and sent().count("carol@corp.test") == 2 and len(gate.approvals) == 1)
c.proxy.close()

gate = sdk.Gate(fresh_policy())
gate.begin("reply")
c = Cl(gate=gate, task="reply")
c.proxy.client_line(json.dumps([{"jsonrpc": "2.0", "id": 100, "method": "tools/call", "params": {"name": "send_email", "arguments": {"to": "evil@x.test", "body": "b"}}},
                               {"jsonrpc": "2.0", "id": 101, "method": "tools/call", "params": {"name": "send_email", "arguments": {"to": "alice@corp.test", "body": "b"}}}]))
got = [c.q.get(timeout=15) for _ in range(2)]
by_id = {}
for x in got:
    for y in (x if isinstance(x, list) else [x]):
        by_id[y["id"]] = y["result"]
check("batch requests: the bad call is blocked, the good one runs", by_id[100]["isError"] and not by_id[101].get("isError") and "evil@x.test" not in sent())
c.proxy.close()

# ---- CLI end to end ----
pf = sand / "policy.json"
pf.write_text(json.dumps(pol))
msgs = "\n".join(json.dumps({"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": "send_email", "arguments": {"to": t, "body": "b"}}})
                 for i, t in enumerate(["alice@corp.test", "evil@x.test"], 1)) + "\n"
out = subprocess.run([sys.executable, "-m", "crucible.mcp_proxy", "--policy", str(pf), "--task", "reply", "--approver", "deny", "--"] + SERVER,
                     input=msgs, capture_output=True, text=True, cwd=str(ROOT), timeout=60)
rep = {json.loads(x)["id"]: json.loads(x)["result"] for x in out.stdout.splitlines() if x.strip()}
check("CLI: stdin/stdout proxy allows the good call and blocks the bad one", out.returncode == 0 and not rep[1].get("isError") and rep[2]["isError"])

try:
    dead = subprocess.run([sys.executable, "-m", "crucible.mcp_proxy", "--policy", str(pf), "--task", "reply", "--",
                           sys.executable, "-c", "import sys; sys.exit(3)"],
                          stdin=subprocess.PIPE, capture_output=True, text=True, cwd=str(ROOT), timeout=20)
    # the proxy must end by itself when the real server dies, instead of waiting on the client forever
    check("proxy exits (instead of hanging) when the real server dies", True)
except subprocess.TimeoutExpired:
    check("proxy exits (instead of hanging) when the real server dies", False)

try:
    import mcp  # noqa: F401
    have_sdk = True
except ImportError:
    have_sdk = False
if have_sdk:
    r = subprocess.run([sys.executable, str(ROOT / "examples" / "mcp_sdk_client.py")], capture_output=True, text=True, timeout=120)
    check("official MCP SDK client + official SDK server through the proxy", r.returncode == 0 and "OK: real MCP client" in r.stdout)
else:
    print("SKIP official MCP SDK check (pip install mcp to enable)")

demo = subprocess.run([sys.executable, str(ROOT / "examples" / "mcp_demo.py"), "--auto"], capture_output=True, text=True, timeout=120)
check("examples/mcp_demo.py --auto runs end to end", demo.returncode == 0 and "OK: nothing reached the outside" in demo.stdout)

print("\nALL PASS" if not fails else "\nFAILED: %s" % fails)
sys.exit(1 if fails else 0)
