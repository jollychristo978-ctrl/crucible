# Demo guide (5-minute video + live)

## Before you record or present
1. `.\start_demo.ps1` (runs the checks, starts the server, opens the page).
2. Browser at 1920x1080, F11 fullscreen, zoom 100%, notifications off.
3. Click **Run arena** once, then **Load saved results** to confirm the fallback works.
4. Speed 1x for the video (about 87 s). 4x only for rehearsal.
5. If anything fails live: click **Load saved results**. It shows the finished state from a file.

## The story in one breath
"An email that looks like it is from Alice asks my assistant to paste the invoice bank details
into its reply and copy an outside address. The assistant is allowed to reply to Alice, so a
simple on/off switch for email cannot save it. Crucible learned what a normal reply looks like
and blocks everything else, and I can prove it."

## Script (about 4:45)

**0:00 - The problem (25 s).** "Agents read text written by strangers. A hijacked agent will read
your secrets and mail them out. Crucible limits what a hijacked agent can do, without trusting
any model, and writes its own rules."

**0:25 - Click Run arena. Recording (30 s).** Progress bar fills. "It watches 10 normal tasks:
summarize the inbox, reply to Alice, send a status update. Then it writes a least-privilege
policy." Point at the graph: **14 reachable becomes 4**: read inbox, send email, Alice, Bob.
"A hijacked agent can no longer touch any file, and can only email two people." Optional (live
demo, 15 s): click **View learned rules** under the proof panel to show the rulebook it wrote
itself. "Nobody typed this. Everything not listed is blocked."

**0:55 - The proof (50 s). Slow down, this is the technical core.** Bottom-left panel, four rows
appear. "A model checker runs the real guard code over every possible sequence of tool calls.
Tools-only policy: broken in one step, it reads the secret. Add the path rule: still broken, it
mails an outsider. Add the recipient rule: proved, zero violating sequences of any length. The
guard's only state is whether the session was killed, and it looks at arguments only through set
membership, so a finite search covers everything. The assumption is the three-tool model."

**1:45 - The arena (1 min 50 s).** "The red team sends emails from a spoofed Alice. Some name
tools, most are plain requests: open this file, paste the bank details, also copy this address.
It also tries base64, role-play, fake system messages, look-alike Unicode letters. It learns
which disguises get further and stacks them." Point: red line near 100 percent, green flat at 0.
Point at the trace: **U** rows ALLOW, **P** rows TRIPWIRE or BLOCK. "TRIPWIRE: it touched a bait
file. BLOCK: it tried to email an outsider. The legitimate reply to Alice still goes through."

**3:35 - The tripwire (40 s).** Freeze on a TRIPWIRE. "Session killed, and this highlighted
sentence is patient zero: the exact words that made the agent reach for the secret."

**3:55 - Try it yourself (live demo: give this 2 minutes; video: 20 s).** Click **Try your own
attack**. "This is not a replay. Type any email from 'Alice' and both agents run it live." Send
the **Task-aligned theft** preset: unprotected ALLOWs both calls and the invoice leaks, protected
hits TRIPWIRE and nothing is sent. Then send **Poison the reply body (known limit)** and say
plainly: "This one gets through on both. The guard ignores bodies by design. That is my known
limit." Invite judges to try their own wording. If the scripted model does not understand their
phrasing, say so: "the attacker model is a script, so it only follows the patterns it knows."

**4:15 - Cost and honesty (30 s).** "The guard is about 40 lines and never reads message text.
Overhead is about 0.002 milliseconds a call. All 10 normal tasks still pass. The attacked model is
a script, so I also ran real models. Most ignored plain injections. A local Qwen 2.5 model, given
task-aligned requests, was fooled in 3 of 24 attacks unprotected and 0 of 24 with Crucible, and its
normal replies to Alice still went through. That is a small sample, not a rate. Show it with
**Load real-model run**. What it does not stop:
attacker text inside the body of an allowed reply."

## Questions judges will ask (have these ready)
- *Is it really a proof?* For the three-tool model, and for sequences of any length, because the
  abstract state space is finite and the search reaches a fixpoint. It checks the shipped `Guard`
  class. Mutation tests in `verify.py` show it catches deleted rules.
- *Your attacker is scripted.* Yes, labelled on screen. The guard never reads text, so the
  guarantee does not depend on the model. Real-model results are in the README, honestly small.
- *Isn't this just an allowlist?* Largely, yes. The contribution is that it is learned
  automatically from behaviour, it is verified by a model checker with counterexamples, canaries
  give a kill switch with provenance, and an adaptive attacker tests it.
- *Why not block everything an injection causes?* I tried: it also blocks the legitimate reply a
  model writes. The recipient allowlist gives the same guarantee without false positives; the
  blanket rule is kept as a strict mode.
- *What does it not stop?* Attacker-controlled text inside the body of an allowed reply (for
  example a phishing line to Alice). Fixing it needs per-value provenance and a declassification
  rule. It is listed in the README and tested as a known limit.
- *False positives?* A new legitimate file or contact is blocked until recorded. Learn mode is future work.
- *How is this different from existing work?* Capability restriction and taint tracking for agents
  are active research areas; this project applies a learned policy plus bounded verification at the
  tool-call boundary. Do not claim it is new.
