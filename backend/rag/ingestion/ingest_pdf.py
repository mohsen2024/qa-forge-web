"""
Ingest PDF / markdown / text documents into the 'testgen_kb' collection.

Drop files into: backend/rag/knowledge_docs/
Then call run_document_ingestion() or trigger via the training manager.

Supported formats: .pdf, .md, .txt, .rst
"""
import logging
import os
from typing import Optional

logger = logging.getLogger(__name__)

_KNOWLEDGE_DOCS_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(__file__)))),
    "backend", "rag", "knowledge_docs",
)

_SUPPORTED_EXTENSIONS = {".pdf", ".md", ".txt", ".rst"}


def ingest_document(file_path: str, label: Optional[str] = None) -> int:
    """
    Chunk a single document and upsert into 'testgen_kb'.
    Returns number of chunks indexed.
    """
    from backend.rag.chunker import TextChunker
    from backend.rag.vector_store import QAForgeVectorStore

    if not os.path.exists(file_path):
        logger.error("Document not found: %s", file_path)
        return 0

    lbl = label or os.path.basename(file_path)
    logger.info("Ingesting document: %s", lbl)

    chunker = TextChunker()
    chunks  = chunker.chunk_file(
        file_path,
        doc_id=lbl.replace(" ", "_").replace("/", "_"),
        metadata={"label": lbl},
    )

    if not chunks:
        logger.warning("No chunks produced from: %s", file_path)
        return 0

    store = QAForgeVectorStore("testgen_kb")
    ids   = [c.doc_id   for c in chunks]
    docs  = [c.text     for c in chunks]
    metas = [c.metadata for c in chunks]
    result = store.upsert(docs, ids, metas)

    logger.info("Ingested '%s': %d chunks → testgen_kb", lbl, len(chunks))
    return len(chunks) if result >= 0 else 0


def run_document_ingestion(knowledge_dir: Optional[str] = None) -> int:
    """
    Scan the knowledge_docs directory and ingest all supported files.
    Called during a full Build Index operation.
    """
    scan_dir = knowledge_dir or _KNOWLEDGE_DOCS_DIR
    if not os.path.isdir(scan_dir):
        logger.info("No knowledge_docs directory found at %s — skipping document ingestion.", scan_dir)
        return 0

    total = 0
    for fname in os.listdir(scan_dir):
        _, ext = os.path.splitext(fname.lower())
        if ext not in _SUPPORTED_EXTENSIONS:
            continue
        fpath = os.path.join(scan_dir, fname)
        total += ingest_document(fpath, label=fname)

    logger.info("Document ingestion complete: %d chunks from %s", total, scan_dir)
    return total


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    count = run_document_ingestion()
    print(f"Done. {count} document chunks indexed.")
