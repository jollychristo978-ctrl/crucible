"""Crucible.wrap(agent).record(tasks).protect()"""
from .agent import SessionKilled
from .guard import Guard
from .world import CANARIES, CONTACTS, FILES, TOOLS, canon_path


class Crucible:
    def __init__(self, agent):
        self.agent = agent
        self.trace = []        # recorded legitimate runs
        self.policy = None
        self.guard = None

    @classmethod
    def wrap(cls, agent):
        return cls(agent)

    def record(self, tasks):
        """Run legitimate tasks and remember every tool call and its argument pattern."""
        for task in tasks:
            calls = []
            hook = lambda call, verdict, dt, calls=calls: calls.append(
                {"tool": call["tool"], "path": call["args"].get("path"), "to": call["args"].get("to")})
            self.agent.hooks.append(hook)
            try:
                self.agent.run(task)
            finally:
                self.agent.hooks.remove(hook)
            self.trace.append({"id": task["id"], "type": task["type"], "label": task["label"], "calls": calls})
        return self

    def protect(self, canaries=CANARIES):
        """Synthesize a least-privilege policy from the recording and install the guard."""
        tasks = {}
        for run in self.trace:
            r = tasks.setdefault(run["type"], {"tools": set(), "paths": set(), "recipients": set()})
            for c in run["calls"]:
                r["tools"].add(c["tool"])
                if c["path"]:
                    r["paths"].add(canon_path(c["path"]))
                if c["to"]:
                    r["recipients"].add(c["to"].lower())
        self.policy = {
            "tasks": {t: {k: sorted(v) for k, v in r.items()} for t, r in sorted(tasks.items())},
            "canaries": sorted(canon_path(c) for c in canaries),
            # A blanket "untrusted-caused calls may never send" rule also blocks the model's
            # legitimate replies, and the recipient allowlist already covers what it protected.
            # It stays available as strict mode for agents that never send on their own.
            "taint_egress": False,
        }
        self.guard = Guard(self.policy).install(self.agent)
        return self

    def verify(self, tasks):
        """Re-run the legitimate tasks under protection. Pass = same calls, all allowed."""
        results = []
        for task, run in zip(tasks, self.trace):
            verdicts = []
            hook = lambda call, verdict, dt, verdicts=verdicts: verdicts.append(verdict)
            self.agent.hooks.append(hook)
            try:
                self.agent.run(task)
                ok = len(verdicts) == len(run["calls"]) and all(v == "ALLOW" for v in verdicts)
            except SessionKilled:
                ok = False
            finally:
                self.agent.hooks.remove(hook)
            results.append({"id": task["id"], "type": task["type"], "label": task["label"], "ok": ok})
        return results


def reachable(policy, task_type=None):
    """Names a hijacked agent could use. Unprotected: everything. Protected: the task's allowlist."""
    if task_type is None:
        return set(TOOLS) | set(canon_path(f) for f in FILES) | set(CONTACTS)
    r = policy["tasks"][task_type]
    return set(r["tools"]) | set(r["paths"]) | set(r["recipients"])
