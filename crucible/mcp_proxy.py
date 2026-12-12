"""Crucible in front of any MCP server (stdio transport).

    # 1. record a normal session: forwards everything and learns a rulebook from the tool calls
    python -m crucible.mcp_proxy --record policy.json --task reply \\
        --constrain "send_email=to;read_file=path" --canary secrets/api_keys.env -- <server command>

    # 2. protect: point your agent at this command instead of the real server
    python -m crucible.mcp_proxy --policy policy.json --task reply --approver console -- <server command>

Only `tools/call` requests are inspected; everything else passes through untouched. A call outside
the rulebook is answered with an MCP tool error and never reaches the real server. The task type is
set by the operator (`--task`), never by the agent. Message text is never inspected.
"""
import argparse
import json
import os
import subprocess
import sys
import threading

from .sdk import Gate, learn


def blocked_reply(msg_id, text):
    return {"jsonrpc": "2.0", "id": msg_id, "result": {"content": [{"type": "text", "text": text}], "isError": True}}


class McpProxy:
    def __init__(self, server_cmd, gate=None, task=None, record=None, out=None, log=None):
        self.cmd, self.gate, self.task, self.record = server_cmd, gate, task, record
        self.out = out or (lambda line: (sys.stdout.write(line + "\n"), sys.stdout.flush()))
        self.log = log or (lambda s: print(s, file=sys.stderr, flush=True))
        self._lock = threading.Lock()
        self._closing = False
        self.proc = self._reader = None

    def start(self):
        self.proc = subprocess.Popen(self.cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                                     encoding="utf-8", bufsize=1)
        self._reader = threading.Thread(target=self._pump, daemon=True)
        self._reader.start()
        return self

    def _pump(self):
        for line in self.proc.stdout:
            self._emit(line.rstrip("\r\n"))

    def _emit(self, line):
        with self._lock:
            self.out(line)

    def _to_server(self, text):
        self.proc.stdin.write(text + "\n")
        self.proc.stdin.flush()

    def client_line(self, line):
        line = line.strip()
        if not line:
            return
        try:
            msg = json.loads(line)
        except ValueError:
            self._to_server(line)
            return
        if isinstance(msg, list):                      # JSON-RPC batch: forward what is allowed
            keep = [m for m in msg if self._intercept(m)]
            if keep:
                self._to_server(json.dumps(keep))
        elif self._intercept(msg):
            self._to_server(line)

    def _intercept(self, m):
        """True = forward to the real server."""
        if not (isinstance(m, dict) and m.get("method") == "tools/call"):
            return True
        params = m.get("params") or {}
        tool, args = str(params.get("name", "")), params.get("arguments") or {}
        if not isinstance(args, dict):
            args = {}
        if self.gate is None:                          # record mode
            self.record.append({"task": self.task, "tool": tool, "args": args})
            return True
        verdict, reason = self.gate.decide_with_approval(tool, args)
        self.log("[crucible] %-8s %s %s  (%s)" % (verdict, tool, json.dumps(args)[:90], reason))
        if verdict == "ALLOW":
            return True
        if "id" in m:
            self._emit(json.dumps(blocked_reply(m["id"], "Blocked by Crucible (%s): %s" % (verdict, reason))))
        return False

    def close(self):
        self._closing = True
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        self._reader.join(5)
        try:
            self.proc.wait(5)
        except subprocess.TimeoutExpired:
            self.proc.kill()

    def serve_stdio(self):
        self.start()
        threading.Thread(target=self._exit_when_server_dies, daemon=True).start()
        for line in sys.stdin:
            self.client_line(line)
        self.close()

    def _exit_when_server_dies(self):
        """If the real server exits, end the proxy too so the client sees EOF instead of hanging."""
        self.proc.wait()
        self._reader.join(2)
        if self._closing:                              # normal shutdown: the client ended first
            return
        self.log("[crucible] the real MCP server exited (code %s); closing" % self.proc.returncode)
        sys.stdout.flush()
        os._exit(self.proc.returncode or 1)


def console_approver(request):
    """Asks on the real console, because stdin/stdout carry the MCP traffic."""
    sys.stderr.write("\n[crucible] task '%s': the agent wants %s %s\n           blocked because: %s\n"
                     "           allow [o]nce, [a]lways for this task, or [d]eny (default): "
                     % (request["task"], request["tool"], json.dumps(request["args"]), request["reason"]))
    sys.stderr.flush()
    try:
        with open("CONIN$" if os.name == "nt" else "/dev/tty", "r") as con:
            answer = con.readline().strip().lower()
    except OSError:
        return "deny"
    return {"o": "once", "a": "always"}.get(answer[:1], "deny")


def _parse_constrain(text):
    return {t.split("=")[0]: t.split("=")[1].split(",") for t in text.split(";") if "=" in t}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="crucible.mcp_proxy", description=__doc__.split("\n")[0])
    ap.add_argument("--task", required=True, help="task type, set by you, never by the agent")
    ap.add_argument("--policy", help="rulebook JSON to enforce")
    ap.add_argument("--record", help="record mode: write a learned rulebook to this file")
    ap.add_argument("--constrain", default="", help='arguments that must stay in bounds, e.g. "send_email=to;read_file=path"')
    ap.add_argument("--canary", action="append", default=[], help="bait value, repeatable")
    ap.add_argument("--approver", choices=["deny", "console"], default="deny")
    ap.add_argument("--max-approvals", type=int, default=3)
    ap.add_argument("--log", help="append every decision to this file (agents often hide a server's stderr)")
    ap.add_argument("server", nargs=argparse.REMAINDER, help="-- then the real MCP server command")
    a = ap.parse_args(argv)
    cmd = a.server[1:] if a.server and a.server[0] == "--" else a.server
    if not cmd or bool(a.policy) == bool(a.record):
        ap.error("give exactly one of --policy or --record, and the server command after --")
    if a.record:
        calls = []
        proxy = McpProxy(cmd, task=a.task, record=calls)
        proxy.serve_stdio()
        with open(a.record, "w", encoding="utf-8") as f:
            json.dump(learn(calls, _parse_constrain(a.constrain), a.canary), f, indent=2)
        print("[crucible] learned %d calls -> %s" % (len(calls), a.record), file=sys.stderr)
        return
    with open(a.policy, encoding="utf-8") as f:
        policy = json.load(f)
    gate = Gate(policy, approver=console_approver if a.approver == "console" else None, max_approvals=a.max_approvals)
    gate.begin(a.task)
    log = None
    if a.log:
        def log(line):
            print(line, file=sys.stderr, flush=True)
            with open(a.log, "a", encoding="utf-8") as f:
                f.write(line + "\n")
    McpProxy(cmd, gate=gate, task=a.task, log=log).serve_stdio()
    if any(x["answer"] == "always" for x in gate.approvals):
        with open(a.policy, "w", encoding="utf-8") as f:
            json.dump(policy, f, indent=2)
        print("[crucible] rulebook updated with your approvals -> %s" % a.policy, file=sys.stderr)


if __name__ == "__main__":
    main()
