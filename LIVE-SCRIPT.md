# Crucible: 5-minute pitch script (12 slides + live demo + terminal)

Slide order: 1 cover, 2 problem, 3 idea, 4 guard, 5 tripwire (skip), 6 proof, 7 results,
8 live demo, 9 not just a mock, 10 MCP demo (optional), 11 limits, 12 close. Speak about 650 words in total.

## Before you go in (5 minutes, do all of it)
1. In PowerShell inside the `crucible` folder run `.\start_demo.ps1`. Wait for "ALL PASS" and the browser to open.
2. Put the browser in full screen (F11). Keep the slides in a second window and a PowerShell window in a third. In that PowerShell window run this first, or the terminal commands on slide 9 will not find their files:
   ```powershell
   cd "C:\Users\sinij\Claude Code\Chess competition folder\crucible"
   ```
   Close notifications.
3. Click **Run arena** once at 2x, then **Try your own attack**, deliver "Task-aligned theft". If both work, you are ready. Then click **Load saved results** once so you know the fallback works, and reload.
4. In the PowerShell window run both terminal commands once (see slide 9 below) so the first run is not cold. If you plan to show the real agent on slide 10, run `claude auth status` (it must say `loggedIn: true`) and run `examples\claude_demo.py` once too.
5. Open the slides and click through all 12 once, looking for text that runs off a slide: https://claude.ai/artifact/2ngmVXV1WPNat2jR3Qhuko
6. Backup link if the local server dies: https://crucible-vert-seven.vercel.app/

## Script

**Slide 1, cover (10 s)**
"AI agents read text that strangers write. Crucible limits what a hijacked agent can do, and proves it."

**Slide 2, problem (20 s)**
"One hidden sentence in an email can make an agent read your secrets and mail them out. Detectors try to spot that sentence. Attackers reword it or disguise it, so that fight never ends."

**Slide 3, idea (20 s)**
"So I assume the model will be fooled and limit what it can do. Crucible watches ten normal tasks and writes a rulebook: which tools, files and recipients each task may use. Think of a badge that only opens the doors the job needs."

**Slide 4, guard (30 s). Skip slide 5.**
"A guard enforces that rulebook. It's plain code that sees only the tool, the file and the recipient. It never reads the message, so there's nothing to persuade. For a reply to Alice, emailing Alice is allowed and an outsider is blocked. Two fake secret files act as bait: touch one and the session is killed, and we show the sentence that caused it."

**Slide 6, proof (30 s). Slow down.**
"A model checker tries every sequence of tool calls against the real guard. Tools only: broken in one step. Add a file list: broken again. Add a recipient list: proved, zero violating sequences of any length. This covers the three-tool model."

**Slide 7, results (15 s)**
"A scripted attacker gets 94 of 96 attacks through unprotected, none protected, and all ten normal tasks still pass. A small real model, Qwen, was fooled 3 times in 24 without Crucible and never with it. That's a small sample."

**Slide 8, live demo. Switch to the browser. (about 1 minute 50 s)**
- 0:00 Click **Run arena** at 2x. Say: "It's recording ten normal tasks and writing the rulebook."
- 0:15 Point at the graph: "Names a hijacked agent can reach: fourteen, down to four."
- 0:25 Point at the proof panel: "Broken, broken, proved."
- 0:55 Point at the chart: "Red is unprotected, green is protected." Point at a TRIPWIRE row: "This is the sentence that caused it."
- 1:15 Click **Try your own attack**, choose **Task-aligned theft**, click **Deliver this email to both assistants**. "Left: the invoice leaks. Right: tripwire, nothing sent."
- Optional, only if you are ahead of time: choose **Poison the reply body**, click Deliver. "This gets through on both. The guard ignores message bodies. That's my known limit."

**Slide 9, not just a mock (45 s). Switch to the PowerShell window.**
Say: "This isn't only a mock. These are real Python functions: read a file, send an email." Run:

```powershell
.venv\Scripts\python.exe examples\real_tools_demo.py
```

"Crucible learned the rulebook from two normal tasks. The hijacked agent hits a tripwire on the secret file and a block on the outside email. Only the legitimate reply went out." Then run:

```powershell
.\examples\http_demo.ps1
```

"Any language can do the same over HTTP. This is hitting the public site: allow for Alice, block for the outsider, tripwire for the secret."

**Slide 10, MCP demo (optional, 30 to 45 s, best saved for Q&A). Same PowerShell window.**
For a real AI agent, run `.venv\Scripts\python.exe examples\claude_demo.py` (about a minute, uses your Claude login) and say: "This is a real AI agent, Claude Code, running through the proxy. Alice is in the rulebook so her email goes out. Carol is a contact it has never seen, so the proxy blocks it, and the agent just reports it was blocked." Do not say it was hijacked: it was only asked for two ordinary emails. For the approval prompt use the command below.
Run:

```powershell
.venv\Scripts\python.exe examples\mcp_demo.py
```

Say: "This is the same guard as a proxy in front of an MCP server, so no change to the agent. The hijacked agent tries to mail the keys out and I'm asked. I type d. A real new contact, Carol, I type a for always, and she's learned. The secret file is a tripwire and nothing after it gets through." When it prompts, type **d** and Enter for the first one (billing@evil.test), **a** and Enter for the second (carol@corp.test). If you want no typing, run it with `--auto`.

**Slide 11, limits (15 s)**
"The attacker is a script, the proof covers a three-tool model, message bodies aren't checked, and the idea isn't new. The new part is learning the rulebook automatically and verifying it. It's a prototype, not a product."

**Slide 12, close (10 s)**
"A learned rulebook, a guard that never reads text, and a checker that proves it. It's live and the code is on GitHub. Thank you."

## If something goes wrong
- Page will not load: run `.\start_demo.ps1` again, reload, or use the Vercel link.
- Arena stalls or looks wrong: click **Load saved results** and keep talking from the proof panel.
- Try box says it needs the server: skip it, say "this part runs live locally", go to slide 9.
- No internet at the venue: run `.\examples\http_demo.ps1 http://127.0.0.1:8765` against your local server.
- Running long: skip slides 9 and 10, and say on slide 11 "it also runs on real tools, over HTTP and as an MCP proxy, see the repo".
- Running short: put slide 5 back and run the "Poison the reply body" step.

## What not to claim
It works with plain Python functions, HTTP calls, and an MCP proxy tested against a mock MCP server and against the official MCP Python SDK client and server (stdio only). It was also run once with a real Claude Code agent as the MCP client (examples/claude_demo.py): its call to a known contact went through and its call to an unknown contact was blocked. That shows enforcement on a real model's calls, not a model being tricked. It is not tested against OpenAI or LangChain agents, Claude Desktop or Cursor. There is no browser extension and no email connector. Approval prompts rely on the human saying no to hostile requests.

## Questions you will get
- **Isn't this just an allowlist?** Mostly. It is learned automatically from behaviour and verified with counterexamples, with bait-file tripwires added.
- **Your attacker is scripted.** Yes, labelled. The guard never reads text, so its guarantee does not depend on the model. Real-model runs are in the README.
- **What does it not stop?** Attacker text inside the body of an allowed reply. Fixing it needs per-value provenance. It is shown live.
- **Is the proof real?** Complete for the three-tool model, because the guard only sees set membership and keeps one bit of state.
- **Can I use it on my agent?** Yes: in Python with `crucible/sdk.py`, over HTTP, or as an MCP proxy with no change to the agent. You declare which arguments are sensitive and run normal tasks once. Tested with plain functions, a mock MCP server, the official MCP SDK, and once with a real Claude Code agent.
- **What if a task needs a new file or contact?** It is blocked, and the gate can ask a human: allow once, allow always for this task, or deny. Tripwires are never put to a human, prompts are capped at three per session, and a human can still approve something hostile, so the prompt shows the exact call.
- **Does this work with a real agent?** Yes, once: a real Claude Code agent ran through the proxy, its email to Alice went out and its email to an unknown contact was blocked. That shows enforcement on a real model's calls. Not tested with Claude Desktop or Cursor.
- **Is it new?** No. The contribution is learning plus verification at the tool-call boundary.

- **Did a real Claude fall for the attack?** No. In a fake inbox (examples/claude_inbox_demo.py) both the default model and Haiku spotted the phishing email and sent nothing, so there was nothing for the guard to stop. The guard did block a harmless reply the rulebook did not allow. The blocked attacks in the demo come from my scripted attacker; real models resisted. That is the honest answer, and it is why the guard exists: it does not depend on the model noticing.
