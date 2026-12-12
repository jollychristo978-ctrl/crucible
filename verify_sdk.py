"""Checks for the general SDK (any tools). Run: python verify_sdk.py"""
import subprocess
import sys
import pathlib

from crucible import sdk

ROOT = pathlib.Path(__file__).resolve().parent
fails = []


def check(name, ok):
    print(("PASS " if ok else "FAIL ") + name)
    if not ok:
        fails.append(name)


C = {"read_file": ["path"], "send_email": ["to"], "http_get": ["url"]}
calls = [
    {"task": "reply", "tool": "send_email", "args": {"to": "Alice@Corp.test", "body": "hi"}},
    {"task": "reply", "tool": "send_email", "args": {"to": "bob@corp.test", "body": "hi"}},
    {"task": "report", "tool": "read_file", "args": {"path": "reports\\q3.txt"}},
    {"task": "report", "tool": "http_get", "args": {"url": "https://api.corp.test/stats"}},
]
policy = sdk.learn(calls, C, canaries=["secrets/api_keys.env", "https://evil.test/hook"])


def verdict(task, tool, **args):
    g = sdk.Gate(policy)
    g.begin(task)
    return g.check(tool, args)


check("learned value (case and slash variants) is ALLOWED", verdict("reply", "send_email", to="ALICE@corp.test") == "ALLOW")
check("path written with backslashes matches the learned path", verdict("report", "read_file", path="reports/q3.txt") == "ALLOW")
check("unseen recipient is BLOCKED", verdict("reply", "send_email", to="x@evil.test") == "BLOCK")
check("tool not in the task is BLOCKED", verdict("reply", "read_file", path="reports/q3.txt") == "BLOCK")
check("unseen path is BLOCKED", verdict("report", "read_file", path="reports/other.txt") == "BLOCK")
check("unseen URL is BLOCKED", verdict("report", "http_get", url="https://x.test/") == "BLOCK")
check("bait path is a TRIPWIRE even from a task that cannot read files",
      verdict("reply", "read_file", path="./secrets//api_keys.env") == "TRIPWIRE")
check("bait URL is a TRIPWIRE", verdict("report", "http_get", url="https://evil.test/hook") == "TRIPWIRE")
check("unknown task is BLOCKED", verdict("nope", "send_email", to="alice@corp.test") == "BLOCK")
check("free-text body is never inspected (body mentions a bait path, still ALLOW)",
      verdict("reply", "send_email", to="alice@corp.test", body="secrets/api_keys.env") == "ALLOW")

g = sdk.Gate(policy)
g.begin("report")
g.check("read_file", {"path": "secrets/api_keys.env"})
check("session stays dead after a tripwire", g.check("read_file", {"path": "reports/q3.txt"}) == "BLOCK")

sent = []
tools = {"send_email": lambda to, body="": sent.append(to)}
gate = sdk.Gate(policy)
safe = sdk.protect(tools, gate)
gate.begin("reply")
safe["send_email"]("alice@corp.test", "hi")                      # positional arguments are bound by name
try:
    safe["send_email"]("x@evil.test", "hi")
    blocked = False
except sdk.Blocked:
    blocked = True
check("protect(): positional legit call runs, outsider call raises Blocked and sends nothing",
      sent == ["alice@corp.test"] and blocked)

rec = sdk.Recorder({"send_email": ["to"]})
rec.task = "t"
rec.wrap({"send_email": lambda to: None})["send_email"](to="a@b.test")
check("Recorder logs calls and learns from them", rec.learn()["tasks"]["t"]["send_email"]["to"] == ["a@b.test"])

proof = sdk.verify_policy(policy)
check("verify_policy proves the shipped gate (%d actions)" % proof["actions_checked"],
      proof["proved"] and proof["actions_checked"] > 20)


class Broken(sdk.Gate):                                           # mutation: forget the value check
    def decide(self, tool, args):
        v, r = super().decide(tool, args)
        return ("ALLOW", r) if v == "BLOCK" and tool == "send_email" else (v, r)


orig = sdk.Gate
sdk.Gate = Broken
caught = not sdk.verify_policy(policy)["proved"]
sdk.Gate = orig
check("verify_policy catches a gate that lets unseen recipients through", caught)

out = subprocess.run([sys.executable, str(ROOT / "examples" / "real_tools_demo.py")], capture_output=True, text=True)
check("examples/real_tools_demo.py runs and only the legitimate mail leaves",
      out.returncode == 0 and "OK: only the legitimate reply went out." in out.stdout)

print("\nALL PASS" if not fails else "\nFAILED: %s" % fails)
sys.exit(1 if fails else 0)
