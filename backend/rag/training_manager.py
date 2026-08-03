"""
RAG Training Manager — controls what goes into the knowledge base.

Philosophy:
  Audit results are NOT auto-ingested. The user explicitly:
    1. Reviews a completed audit → clicks "Stage for RAG Training"
    2. Reviews staged items in the RAG Training Panel
    3. Clicks "Build Index" to trigger actual ingestion

This prevents noisy / incorrect audits from polluting the knowledge base.
"""
import json
import logging
import os
from datetime import datetime
from typing import Any, Dict, List, Optional

from sqlmodel import Field, Session, SQLModel, select

logger = logging.getLogger(__name__)


# ── DB Model ───────────────────────────────────────────────────────────────────

class RAGTrainingItem(SQLModel, table=True):
    """Staging table for audit sessions and test suites queued for RAG training."""

    __tablename__ = "rag_training_queue"

    id:           Optional[int] = Field(default=None, primary_key=True)
    item_type:    str           # "audit_result" | "test_suite" | "document"
    source_label: str           # Human-readable label (e.g. filename or session ID)
    content_json: str           # Serialised payload for ingestion
    status:       str = "staged"  # "staged" | "indexed" | "rejected"
    created_at:   str = Field(default_factory=lambda: datetime.utcnow().isoformat())
    indexed_at:   Optional[str] = None
    doc_count:    Optional[int] = None   # Number of chunks indexed


def init_training_db():
    """Create the training queue table if it doesn't exist (called at startup)."""
    from backend.db import engine
    SQLModel.metadata.create_all(engine)


# ── Manager ────────────────────────────────────────────────────────────────────

class RAGTrainingManager:
    """
    Manages the full lifecycle: staging → review → indexing → rejection.
    """

    def __init__(self):
        from backend.db import engine
        self._engine = engine

    # ── Staging ────────────────────────────────────────────────────────────

    def stage_audit_result(
        self,
        audit_result: Dict[str, Any],
        label: str,
    ) -> int:
        """
        Queue a completed audit result for later training.
        Returns the new staging item ID.
        """
        payload = {
            "audit_result": audit_result,
            "label": label,
            "staged_at": datetime.utcnow().isoformat(),
        }
        return self._insert_item("audit_result", label, json.dumps(payload))

    def stage_test_suite(
        self,
        suite: Dict[str, Any],
        label: str,
    ) -> int:
        """Queue a generated test suite for training the TestGen RAG."""
        payload = {"suite": suite, "label": label}
        return self._insert_item("test_suite", label, json.dumps(payload))

    def stage_document(self, file_path: str, label: Optional[str] = None) -> int:
        """Queue a PDF / markdown file path for ingestion."""
        lbl = label or os.path.basename(file_path)
        payload = {"file_path": file_path, "label": lbl}
        return self._insert_item("document", lbl, json.dumps(payload))

    # ── Listing ────────────────────────────────────────────────────────────

    def list_staged(self, status: str = "staged") -> List[Dict[str, Any]]:
        with Session(self._engine) as s:
            stmt = select(RAGTrainingItem).where(RAGTrainingItem.status == status)
            items = s.exec(stmt).all()
        return [self._item_to_dict(i) for i in items]

    def list_all(self) -> List[Dict[str, Any]]:
        with Session(self._engine) as s:
            items = s.exec(select(RAGTrainingItem).order_by(RAGTrainingItem.id.desc())).all()  # type: ignore
        return [self._item_to_dict(i) for i in items]

    # ── Actions ────────────────────────────────────────────────────────────

    def reject(self, item_id: int) -> bool:
        return self._set_status(item_id, "rejected")

    def build_index(self, item_ids: Optional[List[int]] = None) -> Dict[str, Any]:
        """
        Ingest all staged items (or a specific subset by IDs) into ChromaDB.
        Returns a summary dict with counts and any errors.
        """
        from backend.rag.ingestion.ingest_audit_history import ingest_audit_item
        from backend.rag.ingestion.ingest_protocols import run_protocol_ingestion

        # Always refresh the protocol rules index first
        logger.info("RAGTrainingManager: refreshing protocol rules index...")
        rules_count = run_protocol_ingestion()

        with Session(self._engine) as s:
            if item_ids:
                stmt = select(RAGTrainingItem).where(
                    RAGTrainingItem.id.in_(item_ids),
                    RAGTrainingItem.status == "staged",
                )
            else:
                stmt = select(RAGTrainingItem).where(RAGTrainingItem.status == "staged")
            items = s.exec(stmt).all()

        ingested, errors = 0, []
        for item in items:
            try:
                doc_count = self._ingest_item(item)
                self._mark_indexed(item.id, doc_count)
                ingested += 1
                logger.info("Ingested item %d (%s) → %d chunks", item.id, item.source_label, doc_count)
            except Exception as exc:
                errors.append({"id": item.id, "label": item.source_label, "error": str(exc)})
                logger.error("Failed to ingest item %d: %s", item.id, exc)

        return {
            "rules_chunks_indexed": rules_count,
            "items_ingested": ingested,
            "errors": errors,
            "total_staged": len(items),
        }

    # ── Internal ───────────────────────────────────────────────────────────

    def _ingest_item(self, item: "RAGTrainingItem") -> int:
        payload = json.loads(item.content_json)

        if item.item_type == "audit_result":
            from backend.rag.ingestion.ingest_audit_history import ingest_audit_item
            return ingest_audit_item(
                audit_result=payload["audit_result"],
                session_id=str(item.id),
                label=payload.get("label", item.source_label),
            )

        elif item.item_type == "test_suite":
            from backend.rag.ingestion.ingest_test_suite import ingest_test_suite
            return ingest_test_suite(
                suite=payload["suite"],
                doc_id=f"suite_{item.id}",
                label=payload.get("label", item.source_label),
            )

        elif item.item_type == "document":
            from backend.rag.ingestion.ingest_pdf import ingest_document
            return ingest_document(
                file_path=payload["file_path"],
                label=payload.get("label", item.source_label),
            )

        else:
            raise ValueError(f"Unknown item_type: {item.item_type}")

    def _insert_item(self, item_type: str, label: str, content_json: str) -> int:
        with Session(self._engine) as s:
            item = RAGTrainingItem(
                item_type=item_type,
                source_label=label,
                content_json=content_json,
            )
            s.add(item)
            s.commit()
            s.refresh(item)
            return item.id

    def _set_status(self, item_id: int, status: str) -> bool:
        with Session(self._engine) as s:
            item = s.get(RAGTrainingItem, item_id)
            if not item:
                return False
            item.status = status
            s.add(item)
            s.commit()
        return True

    def _mark_indexed(self, item_id: int, doc_count: int):
        with Session(self._engine) as s:
            item = s.get(RAGTrainingItem, item_id)
            if item:
                item.status = "indexed"
                item.indexed_at = datetime.utcnow().isoformat()
                item.doc_count = doc_count
                s.add(item)
                s.commit()

    @staticmethod
    def _item_to_dict(item: "RAGTrainingItem") -> Dict[str, Any]:
        return {
            "id": item.id,
            "type": item.item_type,
            "label": item.source_label,
            "status": item.status,
            "created_at": item.created_at,
            "indexed_at": item.indexed_at,
            "doc_count": item.doc_count,
        }
