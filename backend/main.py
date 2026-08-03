import logging
import logging.handlers
import os
import sys
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

# ── Logging Setup ─────────────────────────────────────────────
# FIX-ISSUE-9: Structured logging with rotation so audit_log.txt never grows unbounded.
_LOG_LEVEL  = os.environ.get("QAF_LOG_LEVEL", "INFO").upper()
_LOG_DIR    = os.path.join(os.path.dirname(os.path.dirname(__file__)), "logs")
os.makedirs(_LOG_DIR, exist_ok=True)

_formatter = logging.Formatter(
    fmt="%(asctime)s [%(levelname)-8s] %(name)s — %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)

_rotating_handler = logging.handlers.RotatingFileHandler(
    filename=os.path.join(_LOG_DIR, "audit.log"),
    maxBytes=10 * 1024 * 1024,  # 10 MB per file
    backupCount=3,
    encoding="utf-8",
)
_rotating_handler.setFormatter(_formatter)

_console_handler = logging.StreamHandler(sys.stdout)
_console_handler.setFormatter(_formatter)

logging.basicConfig(
    level=getattr(logging, _LOG_LEVEL, logging.INFO),
    handlers=[_rotating_handler, _console_handler],
)

logger = logging.getLogger(__name__)

from backend.db import init_db
from backend.routers import settings, test_gen, regression, pipeline, log_anomaly, coverage, pcap, arxml, reporting, expert_audit, cicd
from backend.routers import rag as rag_router

@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("QA Forge Backend starting up…")
    init_db()
    # Initialise RAG training queue table
    try:
        from backend.rag.training_manager import init_training_db
        init_training_db()
        logger.info("RAG training queue initialised.")
    except Exception as _rag_err:
        logger.warning("RAG training DB init skipped: %s", _rag_err)
    os.makedirs("uploads", exist_ok=True)
    os.makedirs("output", exist_ok=True)
    logger.info("Database initialised and upload directories secured.")
    yield
    logger.info("QA Forge Backend shutting down.")

# BUG-017 FIX: Load allowed origins from env var so HTTPS/production deployments work.
_default_origins = [
    "http://localhost",
    "http://localhost:3000",
    "http://localhost:8000",
    "http://127.0.0.1",
    "http://127.0.0.1:3000",
    "http://127.0.0.1:8000",
    "https://localhost:8000",
    "https://127.0.0.1:8000",
]
_env_origins = os.environ.get("QAF_ALLOWED_ORIGINS", "")
_extra_origins = [o.strip() for o in _env_origins.split(",") if o.strip()]
ALLOWED_ORIGINS = _default_origins + _extra_origins
logger.info("CORS: %d origins allowed.", len(ALLOWED_ORIGINS))

app = FastAPI(
    title="QA Forge API",
    description="Professional QA Automation Toolkit — 7 Tools",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)



# ── API Routers ────────────────────────────────────────────
app.include_router(settings.router,    prefix="/api")
app.include_router(cicd.router,        prefix="/api")
app.include_router(test_gen.router,    prefix="/api")
app.include_router(regression.router,  prefix="/api")
app.include_router(pipeline.router,    prefix="/api")
app.include_router(log_anomaly.router, prefix="/api")
app.include_router(coverage.router,    prefix="/api")
app.include_router(pcap.router,        prefix="/api")
app.include_router(arxml.router,       prefix="/api")
app.include_router(reporting.router,   prefix="/api")
app.include_router(expert_audit.router, prefix="/api")
app.include_router(rag_router.router,   prefix="/api")


# ── Health ─────────────────────────────────────────────────
@app.get("/api/health")
async def health():
    return {"status": "ok", "version": "1.0.0"}


# ── Serve Frontend SPA ─────────────────────────────────────
FRONTEND_DIR = os.path.join(os.path.dirname(__file__), "..", "frontend")
# JS/CSS assets live in frontend/static — mount that as /static
STATIC_DIR = os.path.join(FRONTEND_DIR, "static")

if os.path.isdir(STATIC_DIR):
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

if os.path.isdir(FRONTEND_DIR):
    @app.get("/{full_path:path}", include_in_schema=False)
    async def serve_spa(full_path: str):
        index = os.path.join(FRONTEND_DIR, "index.html")
        return FileResponse(index)
