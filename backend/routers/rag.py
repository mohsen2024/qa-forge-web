"""
RAG API Router — training management and index status endpoints.

Routes:
  GET  /api/rag/status              - Collection stats + embedder health
  GET  /api/rag/training/queue      - List all staging queue items
  POST /api/rag/training/stage      - Stage an audit result or document
  POST /api/rag/training/reject     - Reject a staged item
  POST /api/rag/training/build      - Trigger full index build (manual "Train" action)
  POST /api/rag/training/stage-doc  - Stage a document file by path
  DELETE /api/rag/training/{item_id} - Delete a queue entry
"""
import logging
import os
import re
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, BackgroundTasks, HTTPException, UploadFile, File, Form
from pydantic import BaseModel

logger = logging.getLogger(__name__)

# ── Filename sanitisation (mirrors pcap.py / log_anomaly.py) ──────────────────
_SAFE_FILENAME_RE = re.compile(r"[^a-zA-Z0-9_. -]")


def _sanitize_filename(raw: str) -> str:
    """Strip directory traversal sequences and disallow unsafe characters."""
    name = os.path.basename(raw.replace("\\", "/").replace("\x00", ""))
    name = _SAFE_FILENAME_RE.sub("_", name)
    return name or "upload"

router = APIRouter(prefix="/rag", tags=["RAG Training"])


# ── Pydantic models ────────────────────────────────────────────────────────────

class StageAuditRequest(BaseModel):
    audit_result: Dict[str, Any]
    label: str


class StageIdsRequest(BaseModel):
    item_ids: Optional[List[int]] = None   # None = ingest all staged


class RejectRequest(BaseModel):
    item_id: int


# ── Status ─────────────────────────────────────────────────────────────────────

@router.get("/status")
async def rag_status():
    """Return collection document counts and Ollama embedder health."""
    from backend.rag.audit_rag import AuditRAG
    from backend.rag.testgen_rag import TestGenRAG
    from backend.rag.embedder import get_embedder

    audit_rag   = AuditRAG()
    testgen_rag = TestGenRAG()
    embedder    = get_embedder()

    return {
        "embedder": {
            "model": embedder.model,
            "base_url": embedder.base_url,
            "available": embedder.is_available(),
            "model_pulled": embedder.model_is_pulled(),
        },
        "collections": {
            **audit_rag.stats(),
            **testgen_rag.stats(),
        },
        "ready": audit_rag.is_rules_indexed(),
    }


# ── Training Queue ─────────────────────────────────────────────────────────────

@router.get("/training/queue")
async def list_training_queue(status: Optional[str] = None):
    """List items in the RAG training queue."""
    from backend.rag.training_manager import RAGTrainingManager
    mgr = RAGTrainingManager()
    if status:
        items = mgr.list_staged(status=status)
    else:
        items = mgr.list_all()
    return {"items": items, "total": len(items)}


@router.post("/training/stage")
async def stage_audit_for_training(req: StageAuditRequest):
    """
    Stage a completed audit result for RAG training.
    The audit is NOT ingested immediately — use /build to trigger ingestion.
    """
    from backend.rag.training_manager import RAGTrainingManager
    mgr = RAGTrainingManager()
    item_id = mgr.stage_audit_result(req.audit_result, req.label)
    return {
        "status": "staged",
        "item_id": item_id,
        "message": f"Audit staged for training (ID: {item_id}). Use /rag/training/build to ingest.",
    }


@router.post("/training/stage-document")
async def stage_document(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    label: Optional[str] = Form(None),
):
    """
    Upload a PDF/markdown file and stage it for RAG ingestion.
    Saves the file to backend/rag/knowledge_docs/ and queues it.
    """
    from backend.rag.training_manager import RAGTrainingManager

    docs_dir = os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(__file__))),
        "rag", "knowledge_docs",
    )
    os.makedirs(docs_dir, exist_ok=True)

    save_path = os.path.join(docs_dir, _sanitize_filename(file.filename))
    content = await file.read()
    with open(save_path, "wb") as f:
        f.write(content)

    mgr = RAGTrainingManager()
    item_id = mgr.stage_document(save_path, label=label or file.filename)

    return {
        "status": "staged",
        "item_id": item_id,
        "filename": file.filename,
        "message": f"Document staged (ID: {item_id}). Use /rag/training/build to ingest.",
    }


@router.post("/training/reject")
async def reject_training_item(req: RejectRequest):
    """Mark a staged item as rejected (will not be ingested)."""
    from backend.rag.training_manager import RAGTrainingManager
    mgr = RAGTrainingManager()
    ok = mgr.reject(req.item_id)
    if not ok:
        raise HTTPException(status_code=404, detail=f"Item {req.item_id} not found")
    return {"status": "rejected", "item_id": req.item_id}


@router.delete("/training/{item_id}")
async def delete_training_item(item_id: int):
    """Delete a training queue entry entirely."""
    from backend.rag.training_manager import RAGTrainingManager
    from sqlmodel import Session, select
    from backend.rag.training_manager import RAGTrainingItem
    from backend.db import engine

    with Session(engine) as s:
        item = s.get(RAGTrainingItem, item_id)
        if not item:
            raise HTTPException(status_code=404, detail=f"Item {item_id} not found")
        s.delete(item)
        s.commit()
    return {"status": "deleted", "item_id": item_id}


# ── Build Index ────────────────────────────────────────────────────────────────

_build_in_progress = False


@router.post("/training/build")
async def build_rag_index(
    background_tasks: BackgroundTasks,
    req: Optional[StageIdsRequest] = None,
):
    """
    Trigger a full RAG index build (manual 'Train' action).

    Always re-indexes:
      1. protocols.json → audit_rules + testgen_kb
      2. knowledge_docs/ → testgen_kb

    Then ingests staged items (all staged, or specific IDs if provided).
    Runs as a background task to avoid HTTP timeout.
    """
    global _build_in_progress
    if _build_in_progress:
        return {"status": "already_running", "message": "Index build already in progress."}

    item_ids = req.item_ids if req else None
    background_tasks.add_task(_do_build_index, item_ids)
    return {
        "status": "started",
        "message": "Index build started in background. Check /rag/status for progress.",
    }


def _do_build_index(item_ids: Optional[List[int]]):
    global _build_in_progress
    _build_in_progress = True
    try:
        from backend.rag.training_manager import RAGTrainingManager
        from backend.rag.ingestion.ingest_pdf import run_document_ingestion

        logger.info("RAG: Starting full index build...")

        # 1. Ingest knowledge_docs/ directory (picks up automotive_qa_kb.md + any PDFs)
        doc_count = run_document_ingestion()
        logger.info("RAG: Ingested %d document chunks", doc_count)

        # 2. Ingest staged queue items (calls protocol ingestion internally too)
        mgr = RAGTrainingManager()
        result = mgr.build_index(item_ids=item_ids)
        logger.info("RAG: Index build complete — %s", result)

    except Exception as exc:
        logger.error("RAG index build failed: %s", exc, exc_info=True)
    finally:
        _build_in_progress = False


# ── Quick Ingest (protocols only) ──────────────────────────────────────────────

@router.post("/training/ingest-protocols")
async def ingest_protocols_only(background_tasks: BackgroundTasks):
    """
    Re-index only protocols.json (fast, ~2-5 seconds).
    Useful after updating knowledge/protocols.json.
    """
    background_tasks.add_task(_do_protocol_ingest)
    return {"status": "started", "message": "Protocol rules ingestion started."}


def _do_protocol_ingest():
    from backend.rag.ingestion.ingest_protocols import run_protocol_ingestion
    count = run_protocol_ingestion()
    logger.info("RAG: Protocol ingestion complete — %d chunks", count)
