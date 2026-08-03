"""
Log Anomaly Analysis Router — Production-hardened.

Key improvements:
  - C2  Fixed key mismatch: raw_anomalies (not top_anomalies) fed to AI
  - H2  Analysis offloaded to BackgroundTask (consistent with expert_audit pattern)
  - H3  print() replaced with structured logging
  - H4  Proper HTTP 400 / 413 / 500 status codes instead of always-200
  - H5  Upload size enforced before any file processing
  - New /analyze/status/{task_id} polling endpoint
  - Filename sanitisation on disk writes
"""
import asyncio
import functools
import logging
import os
import re
import time
import uuid
from typing import Any, Dict, Optional

import aiofiles
from fastapi import APIRouter, BackgroundTasks, HTTPException, UploadFile, File

from backend.core.config import settings as app_settings
from backend.core.session_manager import SessionManager
from backend.tools.log_anomaly.detector import LogAnomalyDetector

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/log-anomaly", tags=["Log Anomaly Detector"])

# In-process task store (matches the pattern in expert_audit.py).
# In production this would be Redis / a DB table.
_task_store: Dict[str, Any] = {}

_SAFE_FILENAME_RE = re.compile(r"[^a-zA-Z0-9_. -]")


def _sanitize_filename(raw: str) -> str:
    name = os.path.basename(raw.replace("\\", "/").replace("\x00", ""))
    name = _SAFE_FILENAME_RE.sub("_", name)
    return name or "upload"


def _evict_stale_tasks() -> None:
    now = time.time()
    stale = [
        k for k, v in _task_store.items()
        if v.get("status") in ("COMPLETED", "FAILED")
        and now - v.get("timestamp", now) > app_settings.task_ttl_s
    ]
    for k in stale:
        _task_store.pop(k, None)
    if stale:
        logger.debug("Evicted %d stale log-anomaly tasks.", len(stale))


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@router.get("/status")
async def status():
    return {"status": "ok", "message": "Log Anomaly Detector active"}


@router.post("/analyze", status_code=202)
async def analyze_logs(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
):
    """
    Accept a .log or .txt file, enqueue analysis as a background task,
    and return a task_id for polling via GET /analyze/status/{task_id}.

    The analysis is CPU-bound so it is offloaded to a thread via
    asyncio.to_thread() inside the background worker — the event loop
    is never blocked.
    """
    if not (file.filename or "").endswith((".log", ".txt")):
        raise HTTPException(
            status_code=400,
            detail="Invalid file format. Please upload a .log or .txt file.",
        )

    raw_bytes = await file.read()

    # Enforce upload size limit
    max_bytes = app_settings.max_upload_mb * 1024 * 1024
    if len(raw_bytes) > max_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"File exceeds the {app_settings.max_upload_mb} MB upload limit.",
        )

    content = raw_bytes.decode("utf-8", errors="replace")
    safe_name = _sanitize_filename(file.filename or "upload.log")

    task_id = str(uuid.uuid4())
    _task_store[task_id] = {
        "status": "RUNNING",
        "timestamp": time.time(),
        "result": None,
        "error": None,
    }

    logger.info(
        "Log anomaly task %s created for file '%s' (%d bytes).",
        task_id, safe_name, len(raw_bytes),
    )

    background_tasks.add_task(
        _analysis_worker, task_id, safe_name, content
    )

    return {"task_id": task_id, "status": "PENDING"}


@router.get("/analyze/status/{task_id}")
async def get_analysis_status(task_id: str):
    """Poll the status of a previously submitted log analysis."""
    _evict_stale_tasks()
    task = _task_store.get(task_id)
    if not task:
        raise HTTPException(
            status_code=404,
            detail="Task not found — server may have restarted or task has expired.",
        )
    return task


# ---------------------------------------------------------------------------
# Background worker
# ---------------------------------------------------------------------------

async def _analysis_worker(task_id: str, filename: str, content: str) -> None:
    """
    Background coroutine: runs the CPU-bound detector in a thread, then
    optionally requests an AI expert insight via the LLM client.
    """
    try:
        log_data = [{"name": filename, "content": content}]

        # Offload CPU-bound parsing to a thread so the event loop stays free.
        result = await asyncio.to_thread(
            LogAnomalyDetector.analyze_logs, log_data
        )

        logger.info(
            "Task %s: detector finished — %d anomalies, %d incidents.",
            task_id,
            result["summary"]["total_anomalies_found"],
            result["summary"]["correlated_incidents"],
        )

        # Persist log incidents into the session for the audit report
        session = SessionManager.get_session()
        session.log_incidents = result.get("incidents", [])

        # AI Expert Insight (optional — graceful degradation on failure)
        result["ai_expert_insight"] = await _request_ai_insight(result, task_id)

        _task_store[task_id] = {
            "status": "COMPLETED",
            "timestamp": time.time(),
            "result": result,
            "error": None,
        }

    except Exception:
        logger.exception("Log anomaly task %s failed.", task_id)
        _task_store[task_id] = {
            "status": "FAILED",
            "timestamp": time.time(),
            "result": None,
            "error": "Analysis encountered an internal error. Check server logs.",
        }


async def _request_ai_insight(result: Dict[str, Any], task_id: str) -> str:
    """
    Build an AI expert insight from the top anomalies.
    Returns a string (insight text or a graceful fallback message).
    C2 FIX: uses 'raw_anomalies' — the correct key from the detector.
    """
    try:
        from backend.core.llm_client import get_llm_client
        from backend.core.prompts import PromptLibrary

        # C2 FIX: key is raw_anomalies, not top_anomalies
        anomalies = result.get("raw_anomalies", [])
        if not anomalies:
            logger.info("Task %s: no anomalies — skipping AI insight.", task_id)
            return "No anomalies detected — system log appears healthy."

        top_n = anomalies[:10]
        context_lines = [
            f"[Score {a['score']} | ASIL-{result['summary'].get('rules_version', '?')}] "
            f"{a['source']}:{a['line_num']} — {a['text'][:200]}"
            for a in top_n
        ]
        context = "\n".join(context_lines)

        prompt = PromptLibrary.build_log_anomaly_prompt(context)
        system = PromptLibrary.LOG_ANOMALY_SYSTEM

        llm = get_llm_client(app_settings)
        insight = await asyncio.to_thread(llm.complete, prompt, system)
        logger.info("Task %s: AI insight generated (%d chars).", task_id, len(insight))
        return insight

    except Exception as exc:
        logger.warning("Task %s: AI insight failed — %s", task_id, exc)
        return f"AI insight temporarily unavailable: {exc}"
