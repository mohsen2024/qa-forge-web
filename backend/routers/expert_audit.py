import asyncio
import logging
import os
import time
from typing import Optional, Dict, Any
import aiofiles
from fastapi import APIRouter, UploadFile, File, Form, BackgroundTasks, HTTPException
import uuid
from backend.tools.automotive_qa_pipeline import AutomotiveQAPipeline
from backend.core.session_manager import SessionManager
from backend.core.config import settings
from backend.db import upsert_task, get_task as db_get_task, delete_stale_tasks
import json as _json

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/expert-audit", tags=["Expert Diagnostic Audit"])

# Ephemeral task store — cleaned up on read (TTL-based eviction).
# In production this would be Redis/DB.
task_store: Dict[str, Any] = {}


def _evict_stale_tasks() -> None:
    """Remove completed/failed tasks that have exceeded their TTL."""
    now = time.time()
    stale = [
        k for k, v in task_store.items()
        if v.get("status") in ("COMPLETED", "FAILED")
        and now - v.get("timestamp", now) > settings.task_ttl_s
    ]
    for k in stale:
        task_store.pop(k, None)
    if stale:
        logger.debug("Evicted %d stale tasks from task_store.", len(stale))
    delete_stale_tasks("expert_audit", older_than_seconds=settings.task_ttl_s)


@router.post("/run")
async def run_expert_audit(
    background_tasks: BackgroundTasks,
    arxml_file: Optional[UploadFile] = File(None),
    pcap_file: UploadFile = File(...),
    log_file: Optional[UploadFile] = File(None),
    requirements: str = Form("Analyze for ISO-26262 and Security compliance."),
):
    """
    Triggers the end-to-end Automotive QA Pipeline as a background task.
    """
    session = SessionManager.get_session()

    # FIX-IMP-4: Reject if session already has too many active tasks
    active_count = sum(
        1 for v in task_store.values() if v.get("status") == "RUNNING"
    )
    if active_count >= settings.max_active_tasks:
        raise HTTPException(
            status_code=429,
            detail=f"Too many active audit tasks ({active_count}). Please wait for a task to complete."
        )

    # Read bytes before offloading to worker (file handles close after response)
    p_bytes = await pcap_file.read()

    # FIX-ISSUE-6: Enforce upload size limit on PCAP
    if len(p_bytes) > settings.max_upload_mb * 1024 * 1024:
        raise HTTPException(
            status_code=413,
            detail=f"PCAP file exceeds the {settings.max_upload_mb} MB upload limit."
        )

    a_bytes: Optional[bytes] = None
    a_filename: Optional[str] = None
    if arxml_file and arxml_file.filename:
        a_bytes = await arxml_file.read()
        a_filename = arxml_file.filename

    l_bytes: Optional[bytes] = None
    l_filename: Optional[str] = None
    if log_file and log_file.filename:
        l_bytes = await log_file.read()
        l_filename = log_file.filename

    task_id = str(uuid.uuid4())
    task_store[task_id] = {
        "status": "RUNNING",
        "timestamp": time.time(),
        "results": None,
        "progress": 0,
        "step_label": "Queued...",
    }
    upsert_task(task_id, "expert_audit", status="RUNNING", progress=0, step_label="Queued...")

    # Offload the entire parsing and AI logic to the background
    background_tasks.add_task(
        _audit_worker_task,
        task_id, session, p_bytes, pcap_file.filename,
        a_bytes, a_filename,
        l_bytes, l_filename,
        requirements
    )

    return {"task_id": task_id, "status": "PENDING"}


async def _audit_worker_task(
    task_id: str, session: Any,
    p_bytes: bytes, p_filename: str,
    a_bytes: Optional[bytes], a_filename: Optional[str],
    l_bytes: Optional[bytes], l_filename: Optional[str],
    requirements: str
):
    """
    Background worker: saves uploads, runs the full audit pipeline, cleans up.
    FIX-BUG-3: All CPU-bound pipeline steps are wrapped in run_in_executor inside
    automotive_qa_pipeline.py so this coroutine never blocks the event loop.
    """
    timestamp = int(time.time())
    # FIX-IMP-7: Use consistent 'expert_input_' prefix regardless of file type
    pcap_temp = os.path.join("uploads", f"expert_input_pcap_{timestamp}_{p_filename}")
    # FIX-BUG-4: Track arxml_temp so it is always cleaned up in finally
    arxml_temp: Optional[str] = None
    log_temp: Optional[str] = None

    try:
        # Save PCAP
        async with aiofiles.open(pcap_temp, "wb") as f:
            await f.write(p_bytes)

        # Save ARXML/DBC if provided, otherwise fall back to session path
        if a_bytes and a_filename:
            arxml_temp = os.path.join("uploads", f"expert_input_db_{timestamp}_{a_filename}")
            async with aiofiles.open(arxml_temp, "wb") as f:
                await f.write(a_bytes)
        elif getattr(session, "arxml_path", None) and os.path.exists(session.arxml_path):
            arxml_temp = session.arxml_path  # reuse existing — do NOT delete in finally

        # Save log file if provided
        if l_bytes and l_filename:
            log_temp = os.path.join("uploads", f"expert_input_log_{timestamp}_{l_filename}")
            async with aiofiles.open(log_temp, "wb") as f:
                await f.write(l_bytes)

        # Run pipeline
        pipeline = AutomotiveQAPipeline(session_id=session.session_id)

        def progress_tracker(pct: int, label: str) -> None:
            task_store[task_id]["progress"] = pct
            task_store[task_id]["step_label"] = label
            logger.info("Task %s Progress: %d%% — %s", task_id, pct, label)
            upsert_task(task_id, "expert_audit", progress=pct, step_label=label)

        coro = pipeline.run_full_audit(
            arxml_path=arxml_temp or "",
            pcap_path=pcap_temp,
            log_paths=[log_temp] if log_temp else [],
            requirements=requirements,
            progress_callback=progress_tracker
        )
        results = await asyncio.wait_for(coro, timeout=settings.task_ttl_s)

        # Sync session (only persist if we actually uploaded a new DB file)
        if arxml_temp and results.get("database") and a_bytes:
            session.arxml_path = arxml_temp
            arxml_temp = None  # ownership transferred to session — don't clean up

        task_store[task_id] = {
            "status": "COMPLETED",
            "timestamp": time.time(),
            "results": results,
            "completion_time": time.time(),
            "progress": 100,
            "step_label": "Audit Complete",
        }
        upsert_task(
            task_id, "expert_audit",
            status="COMPLETED", progress=100, step_label="Audit Complete",
            result_json=_json.dumps(results, default=str),
        )

    except asyncio.TimeoutError:
        logger.error("Background audit task %s timed out.", task_id)
        task_store[task_id] = {
            "status": "FAILED",
            "timestamp": time.time(),
            "error": "Audit pipeline timed out. The operation exceeded the maximum allowed time.",
        }
        upsert_task(task_id, "expert_audit", status="FAILED", error="Audit pipeline timed out. The operation exceeded the maximum allowed time.")
    except Exception:
        logger.exception("Background audit task %s failed.", task_id)
        task_store[task_id] = {
            "status": "FAILED",
            "timestamp": time.time(),
            "error": "Audit pipeline encountered an internal error. Check server logs.",
        }
        upsert_task(task_id, "expert_audit", status="FAILED", error="Audit pipeline encountered an internal error. Check server logs.")
    finally:
        # FIX-BUG-4: Clean up ALL temp files, including arxml_temp
        # (arxml_temp is None if ownership was transferred to the session)
        for path in [pcap_temp, arxml_temp, log_temp]:
            if path and os.path.exists(path):
                try:
                    os.remove(path)
                except OSError as exc:
                    logger.warning("Failed to delete temp file %s: %s", path, exc)


@router.get("/status/{task_id}")
async def get_audit_status(task_id: str):
    # FIX-BUG-1: Evict stale completed/failed tasks on every status read
    _evict_stale_tasks()

    task = task_store.get(task_id)
    if not task:
        db_task = db_get_task(task_id)
        if db_task:
            task = {
                "status": db_task.status,
                "progress": db_task.progress,
                "step_label": db_task.step_label,
                "error": db_task.error,
                "results": _json.loads(db_task.result_json) if db_task.result_json else None,
            }
        else:
            return {"status": "FAILED", "error": "Task not found — server may have restarted"}
    return task


@router.post("/stage-training/{task_id}")
async def stage_audit_for_rag_training(task_id: str, label: Optional[str] = None):
    """
    Stage a completed audit result for RAG training.

    The audit findings are added to the training queue but NOT ingested
    into ChromaDB until the user explicitly clicks 'Build Index' in the
    RAG Training Panel (POST /api/rag/training/build).

    Returns the staging item ID for reference.
    """
    task = task_store.get(task_id)
    if not task:
        raise HTTPException(status_code=404, detail="Audit task not found")
    if task.get("status") != "COMPLETED":
        raise HTTPException(
            status_code=400,
            detail=f"Audit is not completed yet (status: {task.get('status')}). "
                   "Only completed audits can be staged for training."
        )

    results = task.get("results", {})
    if not results:
        raise HTTPException(status_code=400, detail="Audit has no results to stage.")

    # Extract the expert analysis portion — this is what the RAG learns from
    expert_findings = results.get("expert_analysis", {})
    pcap_findings   = results.get("pcap_results", {}).get("findings", [])

    audit_payload = {
        "findings":         pcap_findings,
        "expert_analysis":  expert_findings,
        "metrics":          results.get("pcap_results", {}).get("metrics", {}),
        "timeline":         results.get("pcap_results", {}).get("timeline", []),
        "offending_packets": results.get("pcap_results", {}).get("offending_packets", []),
    }

    staging_label = label or f"audit_{task_id[:8]}"

    try:
        from backend.rag.training_manager import RAGTrainingManager
        mgr = RAGTrainingManager()
        item_id = mgr.stage_audit_result(audit_payload, label=staging_label)
        logger.info("Staged audit task %s for RAG training (item_id=%d)", task_id, item_id)
        return {
            "status": "staged",
            "item_id": item_id,
            "label": staging_label,
            "message": (
                f"Audit staged for RAG training (item #{item_id}). "
                "Navigate to the RAG Training Panel and click 'Build Index' to ingest."
            ),
        }
    except Exception as exc:
        logger.error("Failed to stage audit %s: %s", task_id, exc)
        raise HTTPException(status_code=500, detail=f"Staging failed: {exc}")

