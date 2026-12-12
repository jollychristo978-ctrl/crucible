# Crucible pitch (read it out loud twice before you go in)

## 30-second version (elevator)
"AI agents read text strangers write: emails, files. One hidden sentence can hijack an agent so it
reads your secrets and mails them out. You cannot reliably spot that sentence. So Crucible does not
try. It watches an agent do its normal work, writes a least-privilege rulebook from that, enforces
it with a small guard that never reads message text, and a model checker proves the rules hold.
Even a fully hijacked agent can only reach what the rulebook allows."

## 3-minute pitch (with the live demo)

**1. Problem (20 s).** "Agents are getting tools: read mail, open files, send email. The attacker
needs no code, only a sentence in an email. And prompt-injection detectors fail against a
determined attacker, so we need a defence that still works when the model is fooled."

**2. Idea (20 s).** "Limit what any hijacked agent can do. Crucible learns what normal looks
like, which tools, which files, which recipients, and blocks everything else. Bait files act as
tripwires: touch one and the session dies, and we show the sentence that caused it."

**3. Demo (90 s).** Click **Run arena**.
- While it records: "It is watching ten normal tasks and writing the rulebook." Graph: "14 things a
  hijacked agent could reach, now 4."
- Proof panel: "A model checker runs the real guard over every sequence of tool calls. Weak
  policy: broken in one step. Add the rules it asks for: proved, zero violating sequences."
- Chart: "Red is the unprotected agent, green is protected." Point at a TRIPWIRE row and the
  highlighted sentence.
- **Try your own attack**: send "Task-aligned theft" (leaks unprotected, tripwire protected). Then
  "Poison the reply body": "This gets through. That is my known limit."

**4. Honesty + close (40 s).** "The attacker in the arena is a script, labelled on screen. Real
models mostly resist plain injections; a small local Qwen model was fooled 3 times in 24 and
Crucible stopped all 3. The proof covers a three-tool model and bodies are not checked. What is
new here is learning the rulebook automatically and verifying it with counterexamples, not the
idea of an allowlist."

## Numbers (all true)
10 of 10 normal tasks pass protected - reachable 14 to 4 - 96 scripted attacks: 94 work
unprotected, 0 protected - real Qwen 2.5 3B: 3 of 24 unprotected, 0 of 24 protected - overhead
about 0.002 ms per call - 26 automated checks.

## Likely questions, short answers
- **Isn't this just an allowlist?** Mostly. It is learned automatically from behaviour, verified
  with a model checker that finds counterexamples, and paired with canary tripwires.
- **Your attacker is scripted.** Yes, labelled. The guard never reads text, so its guarantee does
  not depend on the model. Real-model runs are in the README and are small.
- **What does it not stop?** Attacker text inside the body of an allowed reply. Fixing it needs
  per-value provenance plus a way to approve content. It is a listed limit and a live preset.
- **Is the proof real?** Complete for the three-tool model: the guard only sees set membership and
  has one bit of state, so a finite search covers every sequence. It checks the shipped code.
- **False positives?** A new legitimate file or contact is blocked until recorded. Learn mode is future work.
- **Is it new?** No. Capability restriction and taint tracking for agents are active research. This
  applies a learned policy plus verification at the tool-call boundary.
- **Why not block anything an injection causes?** It also blocks legitimate replies a model writes.

## If the demo breaks
Click **Load saved results**. If the page is down, run `.\start_demo.ps1` in the crucible folder.
