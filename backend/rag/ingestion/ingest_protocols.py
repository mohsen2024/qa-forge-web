"""
Ingest protocols.json into the 'audit_rules' and 'testgen_kb' ChromaDB collections.

Run directly:
    python -m backend.rag.ingestion.ingest_protocols

Or called automatically by RAGTrainingManager.build_index().
"""
import logging
import os
from typing import Optional

logger = logging.getLogger(__name__)

_PROTOCOLS_JSON = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(__file__)))),
    "backend", "knowledge", "protocols.json",
)


def run_protocol_ingestion(
    protocols_path: Optional[str] = None,
    batch_size: int = 50,
) -> int:
    """
    Chunk and upsert all protocol rules into both vector stores.

    Returns the total number of chunks successfully upserted.
    """
    from backend.rag.chunker import ProtocolRuleChunker
    from backend.rag.vector_store import QAForgeVectorStore

    path = protocols_path or _PROTOCOLS_JSON
    if not os.path.exists(path):
        logger.error("protocols.json not found at: %s", path)
        return 0

    logger.info("Ingesting protocol rules from: %s", path)
    chunker = ProtocolRuleChunker()
    chunks  = chunker.chunk_protocols_json(path)

    if not chunks:
        logger.warning("No chunks produced from protocols.json")
        return 0

    # Target both stores so rules are available for both RAG types
    audit_store   = QAForgeVectorStore("audit_rules")
    testgen_store = QAForgeVectorStore("testgen_kb")

    total = _upsert_in_batches(chunks, audit_store, batch_size, "audit_rules")
    _upsert_in_batches(chunks, testgen_store, batch_size, "testgen_kb")

    logger.info("Protocol ingestion complete: %d chunks → audit_rules + testgen_kb", total)
    return total


def _upsert_in_batches(chunks, store, batch_size: int, label: str) -> int:
    """Upsert chunks in batches to avoid ChromaDB memory spikes."""
    total = 0
    for i in range(0, len(chunks), batch_size):
        batch = chunks[i : i + batch_size]
        ids   = [c.doc_id for c in batch]
        docs  = [c.text   for c in batch]
        metas = [c.metadata for c in batch]
        result = store.upsert(docs, ids, metas)
        if result >= 0:
            total += len(batch)
            logger.debug("Upserted batch %d/%d → %s (%d total)",
                         i // batch_size + 1, (len(chunks) + batch_size - 1) // batch_size,
                         label, result)
    return total


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    count = run_protocol_ingestion()
    print(f"Done. {count} chunks indexed.")
