"""
Ingest a staged generated test suite into 'testgen_kb'.
"""
import logging
from typing import Any, Dict, Optional

logger = logging.getLogger(__name__)


def ingest_test_suite(suite: Dict[str, Any], doc_id: str, label: Optional[str] = None) -> int:
    """
    Chunk a generated test suite and upsert into testgen_kb.
    Returns number of chunks indexed.
    """
    from backend.rag.chunker import TestSuiteChunker
    from backend.rag.vector_store import QAForgeVectorStore

    chunker = TestSuiteChunker()
    chunks  = chunker.chunk_test_suite(
        suite,
        doc_id=doc_id,
        metadata={"label": label or doc_id, "source": "test_suite"},
    )

    if not chunks:
        logger.warning("No chunks produced for test suite '%s'", doc_id)
        return 0

    store = QAForgeVectorStore("testgen_kb")
    ids   = [c.doc_id   for c in chunks]
    docs  = [c.text     for c in chunks]
    metas = [c.metadata for c in chunks]
    result = store.upsert(docs, ids, metas)

    logger.info("Ingested test suite '%s': %d chunks → testgen_kb", label or doc_id, len(chunks))
    return len(chunks) if result >= 0 else 0
