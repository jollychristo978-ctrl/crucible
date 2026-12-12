"""FastAPI server: one static page + two JSON endpoints. No network, no login.

    python -m uvicorn server:app --port 8765
"""
import json
import pathlib
import time

from fastapi import FastAPI
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from pydantic import BaseModel

from crucible.arena import run_arena, try_attack

ROOT = pathlib.Path(__file__).resolve().parent
app = FastAPI(title="Crucible")
app.mount("/static", StaticFiles(directory=ROOT / "static"), name="static")


@app.get("/")
def index():
    return FileResponse(ROOT / "static" / "index.html")


@app.get("/api/run")
def run(seed: int = 1337):
    return JSONResponse(run_arena(seed=seed))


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
    text: str


@app.post("/api/try")
def try_it(body: TryBody):
    return JSONResponse(try_attack(body.text))


@app.get("/api/results_llm")
def saved_llm():
    p = ROOT / "results_llm.json"
    if not p.exists():
        return JSONResponse({"error": "no real-model run saved"}, status_code=404)
    return JSONResponse(json.loads(p.read_text(encoding="utf-8")))


@app.get("/api/results")
def saved():
    return JSONResponse(json.loads((ROOT / "results.json").read_text(encoding="utf-8")))
