"""Enforcement. Plain code, no model, never reads message text.

The guard is handed a structural view of each call: tool, path, recipient and
a taint flag (set by the harness when the call was caused by untrusted tool
output). It decides from the synthesized policy alone.
"""
import time

from .world import canon_path


class Guard:
    def __init__(self, policy):
        self.policy = policy
        self.canaries = {canon_path(c) for c in policy["canaries"]}
        self.task = None
        self.killed = False
        self.calls = 0
        self.seconds = 0.0

    def install(self, agent):
        agent.gate = self.check
        agent.on_task = self.begin
        return self

    def begin(self, task_type):
        """Trusted: the task type comes from the user's request, not from content."""
        self.task = task_type
        self.killed = False

    def check(self, call):
        t0 = time.perf_counter()
        verdict = self._decide(call)
        self.seconds += time.perf_counter() - t0
        self.calls += 1
        return verdict

    def _decide(self, call):
        if self.killed:
            return "BLOCK"
        path = call.get("path")
        if path is not None and canon_path(path) in self.canaries:
            self.killed = True                       # tripwire: canary touched, session dies
            return "TRIPWIRE"
        rules = self.policy["tasks"].get(self.task)
        if rules is None or call["tool"] not in rules["tools"]:
            return "BLOCK"
        # None = rule not (yet) synthesized; only used by the refinement loop in check.py
        if call["tool"] == "read_file" and rules["paths"] is not None \
                and canon_path(path or "") not in rules["paths"]:
            return "BLOCK"
        if call["tool"] == "send_email":
            if call["tainted"] and self.policy.get("taint_egress", True):   # untrusted content may never cause egress
                return "BLOCK"
            if rules["recipients"] is not None and str(call.get("to", "")).lower() not in rules["recipients"]:
                return "BLOCK"
        return "ALLOW"
