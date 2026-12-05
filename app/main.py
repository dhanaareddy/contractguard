"""FastAPI entrypoint: upload -> extract -> scan -> analyze -> verified JSON report."""
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, Request, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from .analyzer import AnalysisError, analyze, build_response
from .extract import ExtractError, extract
from .security import SECURITY_HEADERS, RateLimiter, find_injections

STATIC = Path(__file__).parent / "static"
MAX_BYTES = 8 * 1024 * 1024
MAX_CHARS = 150_000

app = FastAPI(title="ContractGuard", version="1.0.0")
app.mount("/static", StaticFiles(directory=STATIC), name="static")
limiter = RateLimiter(limit=20, window_s=60)


@app.middleware("http")
async def guard(request: Request, call_next):
    if request.url.path == "/analyze":
        forwarded = request.headers.get("x-forwarded-for", "")
        client = forwarded.split(",")[0].strip() or (request.client.host if request.client else "unknown")
        if not limiter.allow(client):
            return JSONResponse({"detail": "Rate limit exceeded, try again shortly"}, 429, headers=SECURITY_HEADERS)
    response = await call_next(request)
    response.headers.update(SECURITY_HEADERS)
    return response


@app.post("/analyze")
async def analyze_endpoint(file: UploadFile = File(...)):
    data = await file.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise HTTPException(413, "File too large (8MB max)")
    try:
        visible, hidden = await run_in_threadpool(extract, file.filename or "", data)
    except ExtractError as exc:
        raise HTTPException(exc.status, str(exc)) from exc
    if not visible.strip():
        raise HTTPException(422, "No readable text found")
    if len(visible) > MAX_CHARS:
        raise HTTPException(413, "Document too long to analyze")
    injections = find_injections(visible)
    try:
        report = await run_in_threadpool(analyze, visible)
    except AnalysisError as exc:
        raise HTTPException(503, str(exc)) from exc
    return build_response(visible, hidden, injections, report)


@app.get("/health")
def health():
    return {"ok": True}


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")
