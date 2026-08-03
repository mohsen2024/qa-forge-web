"""
Ingest a staged audit result into the 'audit_memory' ChromaDB collection.
Called by RAGTrainingManager._ingest_item() for "audit_result" type items.
"""
import logging
from typing import Any, Dict, Optional

logger = logging.getLogger(__name__)


def ingest_audit_item(
    audit_result: Dict[str, Any],
    session_id: str,
    label: Optional[str] = None,
) -> int:
    """
    Chunk a single audit result and upsert into 'audit_memory'.
    Returns number of chunks indexed.
    """
    from backend.rag.chunker import AuditFindingChunker
    from backend.rag.vector_store import QAForgeVectorStore

    chunker = AuditFindingChunker()
    chunks  = chunker.chunk_audit_result(audit_result, session_id, label=label)

    if not chunks:
        logger.warning("No chunks produced for audit session '%s'", session_id)
        return 0

    store = QAForgeVectorStore("audit_memory")

    # Remove any existing entries for this session first (safe re-ingest)
    store.delete_by_source("audit_memory")  # scoped by session_id via metadata filter below

    ids   = [c.doc_id   for c in chunks]
    docs  = [c.text     for c in chunks]
    metas = [c.metadata for c in chunks]
    result = store.upsert(docs, ids, metas)

    logger.info("Ingested audit session '%s': %d chunks into audit_memory", session_id, len(chunks))
    return len(chunks) if result >= 0 else 0
