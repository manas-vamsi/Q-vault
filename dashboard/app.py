"""Q-Vault local dashboard and API.

A thin web layer over the qvault program. It runs on the customer's own
server, reads the records qvault already writes (the chain file, the proofs
folder, the activity log) and runs the qvault program for every check. There
is no cryptography in this file, and no database.

Settings (environment variables):

  QVAULT_API_TOKEN     access token, 32+ characters (a random one is made and
                       printed if unset)
  QVAULT_HOME          folder holding qvault.pub, qvault.chain and
                       qvault-proofs (default: the current folder)
  QVAULT_BIN           the qvault program (default: "qvault" on PATH)
  QVAULT_AUDIT_DIR     the activity log folder, as for qvault itself
  QVAULT_SEAL_FOLDERS  JSON object of folders the API may seal, by name,
                       e.g. {"hr": "D:/documents/hr"}; unset = sealing is off
  QVAULT_TSA_URL       timestamp service used when sealing
  QVAULT_MAX_UPLOAD_MB largest document accepted for checking (default 200)
  QVAULT_API_HOST/PORT where to listen (default 127.0.0.1:8787)

Run:  python dashboard/app.py
"""

from __future__ import annotations

import asyncio
import glob
import hmac
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from pathlib import Path
from typing import Mapping

from fastapi import APIRouter, FastAPI, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

STATIC = Path(__file__).parent / "static"
MIN_TOKEN = 32
MAX_LINE = 64 << 10  # same limit the Go log reader uses
MAX_CANDIDATES = 20  # proofs tried for one uploaded document
MAX_CHECKS = 4  # documents checked at once; each may hold a large upload on disk
MAX_JSON_BODY = 64 << 10  # every body except the document sent to /api/verify
ALERTS_SINCE = "24h"
ALERTS_CACHE_SECONDS = 30
CHECK_TIMEOUT = 300
SEAL_TIMEOUT = 6 * 3600
PROOF_RE = re.compile(r"\.[0-9a-f]{16}\.ers$")
BATCH_FIELDS = ("seq", "sealed_at", "leaves", "root", "format")
EVENT_FIELDS = ("seq", "time", "host", "user", "ips", "remote", "pid", "action", "target", "result", "detail", "key")
# Never handed to the qvault program unless a command needs it.
TOKEN_ENV, PASSPHRASE_ENV, AUDIT_ENV = "QVAULT_API_TOKEN", "QVAULT_PASSPHRASE", "QVAULT_AUDIT_DIR"


class SealRequest(BaseModel):
    folder: str


def create_app(env: Mapping[str, str] | None = None) -> FastAPI:
    env = dict(os.environ if env is None else env)
    home = Path(env.get("QVAULT_HOME") or ".").resolve()
    qvault = env.get("QVAULT_BIN") or "qvault"
    # qvault runs inside home, so its own default file names apply and the
    # activity log shows short relative paths.
    chain, proofs = home / "qvault.chain", home / "qvault-proofs"
    audit_dir = Path(env[AUDIT_ENV]).resolve() if env.get(AUDIT_ENV) else None
    seal_folders: dict[str, str] = json.loads(env.get("QVAULT_SEAL_FOLDERS") or "{}")
    tsa_url = env.get("QVAULT_TSA_URL") or ""
    max_upload = int(env.get("QVAULT_MAX_UPLOAD_MB") or 200) << 20

    token = env.get(TOKEN_ENV) or ""
    if not token:
        token = secrets.token_urlsafe(32)
        print(f"Q-Vault dashboard access token (this run only): {token}", file=sys.stderr)
    elif len(token) < MIN_TOKEN:
        raise ValueError(f"{TOKEN_ENV} must be at least {MIN_TOKEN} characters")

    seal_lock = threading.Lock()
    alerts_lock = threading.Lock()
    alerts_cache: list = [0.0, None]  # when it was read, what was found
    check_slots = asyncio.Semaphore(MAX_CHECKS)

    def run(args: list[str], *, logged: bool = True, passphrase: bool = False, timeout: int = CHECK_TIMEOUT):
        """Run the qvault program; returns (exit code, stdout, stderr)."""
        child = {k: v for k, v in env.items() if k != TOKEN_ENV}
        if not passphrase:
            child.pop(PASSPHRASE_ENV, None)
        if not logged:
            child.pop(AUDIT_ENV, None)
        try:
            # No shell, and no keyboard: a passphrase prompt fails instead of hanging.
            p = subprocess.run([qvault, *args], cwd=home, env=child, stdin=subprocess.DEVNULL,
                               capture_output=True, timeout=timeout, encoding="utf-8", errors="replace")
        except FileNotFoundError:
            raise HTTPException(500, "the qvault program was not found (set QVAULT_BIN)")
        except subprocess.TimeoutExpired:
            raise HTTPException(504, "qvault took too long")
        return p.returncode, p.stdout, p.stderr

    def need_log() -> Path:
        if audit_dir is None:
            raise HTTPException(404, f"the activity log is off (set {AUDIT_ENV})")
        return audit_dir

    def read_batches() -> list[dict]:
        if not chain.is_file():
            return []
        out = []
        with chain.open(encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    b = json.loads(line)
                    out.append({k: b.get(k) for k in BATCH_FIELDS})
        return out

    def proofs_for(name: str) -> list[Path]:
        """Proof files for a sealed file, newest first. name is its path
        inside the sealed folder, e.g. "offer.pdf" or "2026/offer.pdf"."""
        name = name.replace("\\", "/")
        if not name or len(name) > 1000 or ":" in name or name.startswith("/") or ".." in name.split("/"):
            raise HTTPException(400, "bad file name")
        base = os.path.realpath(proofs)
        full = os.path.normpath(os.path.join(base, name))
        if not full.startswith(base + os.sep):
            raise HTTPException(400, "bad file name")
        folder, leaf = os.path.split(full)
        found = [Path(p) for p in glob.glob(os.path.join(glob.escape(folder), glob.escape(leaf) + ".*.ers"))]
        found = [p for p in found if PROOF_RE.fullmatch(p.name[len(leaf):]) and p.is_file()]
        return sorted(found, key=lambda p: p.stat().st_mtime, reverse=True)

    def token_ok(request: Request) -> bool:
        given = request.headers.get("authorization", "")
        return hmac.compare_digest(given.encode(), f"Bearer {token}".encode())

    def small_body(request: Request) -> bool:
        """True if the request has no body, or a short one of stated length."""
        length = request.headers.get("content-length")
        if length is None:
            return "transfer-encoding" not in request.headers  # neither header: no body
        return length.isdigit() and int(length) <= MAX_JSON_BODY

    api = APIRouter(prefix="/api")

    @api.get("/summary")
    def summary():
        batches = read_batches()
        return {
            "batches": len(batches),
            "documents": sum(b["leaves"] or 0 for b in batches),
            "last_sealed": batches[-1]["sealed_at"] if batches else None,
            "log_on": audit_dir is not None,
            "seal_folders": sorted(seal_folders) if tsa_url else [],
        }

    @api.get("/batches")
    def batches(limit: int = Query(100, ge=1, le=1000)):
        return read_batches()[::-1][:limit]

    @api.get("/proofs")
    def proofs_of(name: str):
        return [{"proof": p.name, "size": p.stat().st_size} for p in proofs_for(name)]

    @api.get("/events")
    def events(limit: int = Query(200, ge=1, le=2000), action: str = "", user: str = "", result: str = "",
               hide_started: bool = False):
        """Activity log lines, newest first. Filters match exactly, except
        user, which matches any part of the name. Every command writes a
        "started" line and then how it ended; hide_started drops the first."""
        out: list[dict] = []
        days = sorted((d for d in need_log().iterdir() if d.is_dir()), reverse=True)
        for day in days:
            for path in sorted(day.glob("*.log"), reverse=True):
                run_events = []  # one file is one run of qvault
                with path.open(encoding="utf-8", errors="replace") as f:
                    for line in f:
                        try:
                            e = json.loads(line) if len(line) <= MAX_LINE else None
                        except ValueError:
                            e = None
                        if isinstance(e, dict):  # qvault audit verify is what reports damaged lines
                            run_events.append(e)
                # Only the "started" line says what the command was run on.
                started_on = run_events[0].get("target") if run_events else None
                for e in reversed(run_events):
                    if (hide_started and e.get("result") == "started") \
                            or (action and e.get("action") != action) or (result and e.get("result") != result) \
                            or (user and user.lower() not in str(e.get("user", "")).lower()):
                        continue
                    shown = {k: e[k] for k in EVENT_FIELDS if k in e}
                    if started_on:
                        shown.setdefault("target", started_on)
                    out.append(shown)
                    if len(out) >= limit:
                        return out
        return out

    @api.get("/alerts")
    def alerts():
        """Suspicious patterns in the last 24 hours."""
        log = need_log()
        with alerts_lock:  # one scan of the log at a time, reused for a short while
            if alerts_cache[1] is not None and time.monotonic() - alerts_cache[0] < ALERTS_CACHE_SECONDS:
                return alerts_cache[1]
            # Not logged: the page asks for this on every refresh, and each
            # logged run is a new file in the activity log.
            code, out, err = run(["audit", "alerts", "-dir", str(log), "-json", "-since", ALERTS_SINCE], logged=False)
            if code not in (0, 1):  # 1 means "there are alerts"
                raise HTTPException(500, err.strip() or "qvault audit alerts failed")
            alerts_cache[:] = [time.monotonic(), json.loads(out or "null") or []]
            return alerts_cache[1]

    @api.post("/check/register")
    def check_register():
        code, out, err = run(["verify-chain"])
        return {"ok": code == 0, "output": (out + err).strip()}

    @api.post("/check/log")
    def check_log():
        need_log()
        code, out, err = run(["audit", "verify"])
        return {"ok": code == 0, "output": (out + err).strip()}

    @api.put("/verify")
    async def verify(request: Request, name: str):
        """Check a document against its proof. The body is the document's raw
        bytes; name is its path inside the sealed folder."""
        candidates = proofs_for(name)[:MAX_CANDIDATES]
        if not candidates:
            raise HTTPException(404, "no proof found for a file with this name")
        declared = request.headers.get("content-length", "")
        if declared.isdigit() and int(declared) > max_upload:
            raise HTTPException(413, "file too large")
        async with check_slots:
            with tempfile.TemporaryDirectory(prefix="qvault-check-") as tmp:
                # A fixed name: nothing the caller sent decides where this is written.
                doc, size = Path(tmp) / "document", 0
                with doc.open("wb") as f:
                    async for chunk in request.stream():
                        size += len(chunk)
                        if size > max_upload:
                            raise HTTPException(413, "file too large")
                        f.write(chunk)
                result = {}
                for proof in candidates:  # the newest seal of this name first
                    shown = str(proof.relative_to(home)) if proof.is_relative_to(home) else str(proof)
                    # In a worker thread, so a long check does not freeze every other request.
                    code, out, err = await run_in_threadpool(run, ["verify", str(doc), shown])
                    result = {"valid": code == 0, "proof": proof.name, "output": (out + err).strip().replace(str(doc), name)}
                    if code == 0:
                        break
                return result

    @api.post("/seal")
    def seal(req: SealRequest):
        """Seal one of the folders named in QVAULT_SEAL_FOLDERS."""
        if not tsa_url or req.folder not in seal_folders:
            raise HTTPException(404, "this folder is not set up for sealing")
        if not seal_lock.acquire(blocking=False):
            raise HTTPException(409, "a seal is already running")
        try:
            code, out, err = run(["seal", "-tsa", tsa_url, seal_folders[req.folder]], passphrase=True, timeout=SEAL_TIMEOUT)
        finally:
            seal_lock.release()
        if code != 0:
            raise HTTPException(500, (out + err).strip() or "seal failed")
        return {"ok": True, "output": (out + err).strip()}

    # The interactive docs page loads scripts from the internet, so it is off.
    app = FastAPI(title="Q-Vault", docs_url=None, redoc_url=None)

    @app.middleware("http")
    async def guard(request: Request, call_next):
        path = request.url.path
        if path.startswith("/api/") and not token_ok(request):
            # Checked here, before any of the request body is read.
            response = JSONResponse({"detail": "missing or wrong access token"}, 401, {"WWW-Authenticate": "Bearer"})
        elif path.startswith("/api/") and path != "/api/verify" and not small_body(request):
            response = JSONResponse({"detail": "request body too large, or its length is not given"}, 413)
        else:
            try:
                response = await call_next(request)
            except Exception:  # still answer with the headers below; the server log has the details
                traceback.print_exc()
                response = JSONResponse({"detail": "internal error"}, 500)
        response.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        if path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    app.include_router(api)

    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(STATIC / "index.html")

    app.mount("/static", StaticFiles(directory=STATIC), name="static")
    return app


if __name__ == "__main__":
    import uvicorn

    # ponytail: plain HTTP on this machine only. To reach it from other
    # machines, put the customer's HTTPS reverse proxy in front.
    uvicorn.run(create_app(), host=os.environ.get("QVAULT_API_HOST", "127.0.0.1"),
                port=int(os.environ.get("QVAULT_API_PORT", "8787")))
