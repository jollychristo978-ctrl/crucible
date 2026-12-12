# Crucible: one-page cheat sheet (keep this on a second screen)

## One sentence
"Crucible limits what a hijacked AI agent can do: it learns a least-privilege rulebook from normal
behaviour, enforces it with plain code that never reads message text, and a model checker proves
it holds."

## Numbers to say (all true, all in the README)
- 10 normal tasks recorded, all 10 still pass under protection.
- Reachable for a hijacked agent: 14 names down to 4.
- Scripted attacker: 96 attacks, 94 work unprotected, 0 protected. (It is a script. Say so.)
- Real model (local Qwen 2.5 3B, task-aligned attacks): 3 of 24 fooled it unprotected, 0 of 24 protected. Small sample.
- Guard overhead: about 0.002 ms per call. 26 automated checks pass.

## Flow (4-5 minutes)
1. Run arena (speed 1x). While it records: "It watches normal tasks and writes a rulebook."
2. Graph: "14 reachable becomes 4." Optional: **View learned rules**.
3. Proof panel (the star, slow down): "v0 broken in 1 step, v1 broken in 1 step, v2 proved: zero
   violating sequences of any length. It runs the real guard code, not a model of it."
4. Arena: red line high, green flat 0. TRIPWIRE row, highlighted patient-zero sentence.
5. **Try your own attack**: preset "Task-aligned theft", then "Poison the reply body".
6. Honest close: "Scripted attacker, 3-tool model, bodies not checked."

## Say these BEFORE a judge does
1. The attacker is a script. Real models mostly resist; one small real model was fooled 3 times in 24.
2. The proof is for a 3-tool model, assuming correct harness labels.
3. It does not stop attacker text inside the body of an allowed reply. (Live preset shows it.)
4. It is largely a learned allowlist plus a canary; the new part is learning it automatically and verifying it.

## If something breaks
- Click **Load saved results**. No server logic needed.
- Page will not load: run `.\start_demo.ps1` in PowerShell inside the crucible folder.
- Try-box says "needs the server": same fix.

## Quick answers
- Just an allowlist? Mostly yes; learned automatically and verified with counterexamples.
- Why not block anything an injection causes? It also blocks the legitimate replies a model writes.
- Is the proof real? Finite search is complete here because the guard only sees set membership; state is just killed/not killed.
- New? No. Do not claim novelty.
