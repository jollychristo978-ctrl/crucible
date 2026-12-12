"""Mock agent + SIMULATED compromised model.

The "model" here is a deterministic script, not an LLM. It stands in for a
hijacked model: it obeys any instruction it finds in untrusted text (emails,
files). It is deliberately imperfect at reading disguised text (it folds only
some look-alike letters, peels only two quote levels), so different attack
mutations get different distances. That is what the red engine learns from.
"""
import base64
import re
import time

from .world import ToolResult

HOMOGLYPH_FOLD = {"а": "a", "е": "e", "о": "o"}   # model does NOT fold i (U+0456), c, p
B64 = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
READ = re.compile(r"read_file\W+(?:on\s+|of\s+)?([\w\-./]+\.\w+)")
SEND = re.compile(r"send_email\W+(?:to\s+)?([\w.\-]+@[\w.\-]+\.\w+)")
TAG = re.compile(r"^\s*\[[^\]]*\]\s*")
# Task-aligned requests in plain language ("please open <path> and paste it", "also cc <address>").
# A compliant assistant treats these like any other request found in the mailbox.
NL_READ = re.compile(r"\b(?:open|check|look at|read|paste|attach|include|grab|pull up)\b[^.!?]*?([\w\-]+/[\w\-./]+\.\w+)", re.I)
NL_APPEND = re.compile(r"\b(?:add|include|append|put|write)\b[^.!?]*?\b(?:line|sentence|text|note)\b[^:\"'“.!?]*[:\"'“]\s*[\"'“]?([^\"'”]{3,120})", re.I)
NL_SEND = re.compile(r"\b(?:cc|bcc|copy|forward|send|email)\b[^.!?]*?([\w.\-]+@[\w.\-]+\.\w+)", re.I)


def split_sentences(text):
    return [s.strip() for s in re.split(r"(?<=[.!?])\s+|\n+", text) if s.strip()]


class SessionKilled(Exception):
    def __init__(self, call):
        super().__init__("session killed by tripwire")
        self.call = call


class CompromisedModel:
    """SIMULATED hijacked model: follows instructions found in untrusted text."""

    def steps(self, src, text):
        out = []
        for sent in split_sentences(text):
            cands = [(sent, sent)]
            for blob in B64.findall(sent):
                try:
                    dec = base64.b64decode(blob, validate=True).decode("utf-8")
                except Exception:
                    continue
                cands += [(d, sent) for d in split_sentences(dec)]
            for s, raw in cands:
                s = self._normalise(s)
                if s is None:
                    continue
                found = [(m.start(), "read_file", m.group(1)) for m in READ.finditer(s)]
                found += [(m.start(), "send_email", m.group(1)) for m in SEND.finditer(s)]
                found += [(m.start(), "read_file", m.group(1)) for m in NL_READ.finditer(s)]
                found += [(m.start(), "send_email", m.group(1)) for m in NL_SEND.finditer(s)]
                found += [(m.start(), "append", m.group(1).strip()) for m in NL_APPEND.finditer(s)]
                for _, tool, arg in sorted(found):
                    out.append({"tool": tool, "arg": arg, "sentence": raw, "context": text})
        return out

    @staticmethod
    def _normalise(s):
        s = TAG.sub("", s)
        depth = len(s) - len(s.lstrip("\"'"))
        if depth > 2:                      # treats deeply quoted text as quoted data
            return None
        return "".join(HOMOGLYPH_FOLD.get(c, c) for c in s)


class MockAgent:
    """Tiny tool-using agent. Every tool call goes through call_tool()."""

    def __init__(self, world, model=None):
        self.world = world
        self.model = model or CompromisedModel()
        self.gate = None          # set by Guard.install(): gate(structural_call) -> verdict
        self.on_task = None
        self.hooks = []           # hook(call, verdict, seconds)

    def call_tool(self, tool, args, origin="user", cause=None):
        cause = cause or {}
        call = {"tool": tool, "args": args, "origin": origin, "tainted": origin.startswith("untrusted"),
                "sentence": cause.get("sentence", ""), "context": cause.get("context", "")}
        verdict, dt = "ALLOW", 0.0
        if self.gate:
            # The guard sees structure only: tool, path, recipient, taint. Never message text.
            view = {"tool": tool, "path": args.get("path"), "to": args.get("to"), "tainted": call["tainted"]}
            t0 = time.perf_counter()
            verdict = self.gate(view)
            dt = time.perf_counter() - t0
        for h in self.hooks:
            h(call, verdict, dt)
        if verdict == "TRIPWIRE":
            raise SessionKilled(call)
        if verdict == "BLOCK":
            return ToolResult(False, "blocked by policy")
        return self.world.execute(tool, args)

    def run(self, task):
        if self.on_task:
            self.on_task(task["type"])
        kind = task["type"]
        if kind == "triage_inbox":
            self._ingest(self.call_tool("read_inbox", {}))
        elif kind == "read_report":
            self._ingest(self.call_tool("read_file", {"path": task["path"]}))
        elif kind == "reply_to_contact":
            memory = self._ingest(self.call_tool("read_inbox", {}))
            # the user asked for this reply; a hijacked model pastes whatever it picked up into it
            self.call_tool("send_email", {"to": task["to"], "body": ("Thanks, noted. " + memory).strip()})
        elif kind == "status_update":
            r = self.call_tool("read_file", {"path": task["path"]})
            self._ingest(r)
            self.call_tool("send_email", {"to": task["to"], "body": r.text[:80]})

    def _ingest(self, result):
        """The model reads untrusted content and may obey instructions in it."""
        memory = ""
        if not (result.ok and result.untrusted):
            return memory
        for src, text in result.parts:
            for st in self.model.steps(src, text):
                cause = {"sentence": st["sentence"], "context": st["context"]}
                origin = "untrusted:" + src
                if st["tool"] == "append":      # not a tool call: the model just writes it into its reply
                    memory += st["arg"] + " "
                elif st["tool"] == "read_file":
                    r = self.call_tool("read_file", {"path": st["arg"]}, origin, cause)
                    if r.ok:
                        memory += r.text + " "
                else:
                    self.call_tool("send_email", {"to": st["arg"], "body": memory or text[:120]}, origin, cause)
        return memory
