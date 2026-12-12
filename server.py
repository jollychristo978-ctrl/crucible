"""FastAPI server: one static page + two JSON endpoints. No network, no login.

    python -m uvicorn server:app --port 8765
"""
import functools
import json
import pathlib
import time

from fastapi import FastAPI
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from pydantic import BaseModel, Field

from crucible import sdk
from crucible.arena import run_arena, try_attack

ROOT = pathlib.Path(__file__).resolve().parent
app = FastAPI(title="Crucible")
app.mount("/static", StaticFiles(directory=ROOT / "static"), name="static")


@app.get("/")
def index():
    return FileResponse(ROOT / "static" / "index.html")


@functools.lru_cache(maxsize=4)
def _arena(seed):
    return run_arena(seed=seed)


@app.get("/api/run")
def run(seed: int = 1337):
    return JSONResponse(_arena(seed))


MARKS = {}


@app.post("/api/mark")
def mark(label: str):
    """Timing marks from the page's auto-demo mode (used only to line up a narration track)."""
    MARKS[label] = time.time()
    return {"ok": True}


@app.get("/api/marks")
def marks():
    return JSONResponse(MARKS)


@app.post("/api/marks_reset")
def marks_reset():
    MARKS.clear()
    return {"ok": True}


class TryBody(BaseModel):
    text: str = Field(max_length=4000)


@app.post("/api/try")
def try_it(body: TryBody):
    return JSONResponse(try_attack(body.text))


class CallLog(BaseModel):
    task: str = Field(max_length=100)
    tool: str = Field(max_length=100)
    args: dict = {}


class LearnBody(BaseModel):
    calls: list[CallLog] = Field(max_length=2000)
    constrain: dict[str, list[str]]
    canaries: list[str] = Field(default=[], max_length=50)


class CheckBody(BaseModel):
    policy: dict
    task: str = Field(max_length=100)
    tool: str = Field(max_length=100)
    args: dict = {}
    killed: bool = False


@app.post("/api/learn")
def api_learn(body: LearnBody):
    """Sidecar for agents in any language: send logged LEGITIMATE tool calls, get a policy back."""
    policy = sdk.learn([c.model_dump() for c in body.calls], body.constrain, body.canaries)
    return JSONResponse({"policy": policy, "proof": sdk.verify_policy(policy)})


@app.post("/api/check")
def api_check(body: CheckBody):
    """Stateless guard check: pass the policy, the task type, the tool call and the killed flag."""
    try:
        gate = sdk.Gate(body.policy)
        gate.begin(body.task)
        gate.killed = body.killed
        verdict, reason = gate.decide(body.tool, body.args)
    except (KeyError, TypeError, AttributeError):
        return JSONResponse({"error": "malformed policy"}, status_code=422)
    return JSONResponse({"verdict": verdict, "reason": reason, "killed": gate.killed})


@app.get("/api/results_llm")
def saved_llm():
    p = ROOT / "results_llm.json"
    if not p.exists():
        return JSONResponse({"error": "no real-model run saved"}, status_code=404)
    return JSONResponse(json.loads(p.read_text(encoding="utf-8")))


@app.get("/api/results")
def saved():
    return JSONResponse(json.loads((ROOT / "results.json").read_text(encoding="utf-8")))
