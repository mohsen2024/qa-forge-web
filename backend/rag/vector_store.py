"""
ChromaDB persistent vector store wrapper for QA Forge RAG.
"""
import logging
import os
from typing import List, Optional

logger = logging.getLogger(__name__)

# Lazy import — chromadb is optional; system degrades gracefully when absent.
_chroma_available = False
try:
    import chromadb
    from chromadb.config import Settings as ChromaSettings
    _chroma_available = True
except ImportError:
    logger.warning("chromadb not installed. RAG features disabled. Run: pip install chromadb")


# Default persistence path relative to the project root
_DEFAULT_PERSIST_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(__file__))),
    "backend", "data", "chroma_db"
)


class QAForgeVectorStore:
    """
    Thin wrapper around ChromaDB with cosine similarity and graceful
    degradation when the dependency is not installed.
    """

    def __init__(self, collection_name: str, persist_dir: Optional[str] = None):
        self.collection_name = collection_name
        self.available = _chroma_available
        self._collection = None

        if not self.available:
            return

        persist_path = persist_dir or _DEFAULT_PERSIST_DIR
        os.makedirs(persist_path, exist_ok=True)

        try:
            self._client = chromadb.PersistentClient(
                path=persist_path,
                settings=ChromaSettings(anonymized_telemetry=False),
            )
            self._collection = self._client.get_or_create_collection(
                name=collection_name,
                metadata={"hnsw:space": "cosine"},
            )
            logger.info("ChromaDB collection '%s' ready (%d docs).",
                        collection_name, self._collection.count())
        except Exception as exc:
            logger.error("Failed to initialise ChromaDB: %s", exc)
            self.available = False

    # ── Write ──────────────────────────────────────────────────────────────

    def upsert(
        self,
        documents: List[str],
        ids: List[str],
        metadatas: Optional[List[dict]] = None,
        embeddings: Optional[List[List[float]]] = None,
    ) -> int:
        """
        Upsert chunks into the collection.
        Returns the number of documents now in the collection, or -1 on failure.
        """
        if not self.available or not documents:
            return -1
        try:
            kwargs: dict = dict(documents=documents, ids=ids)
            if metadatas:
                kwargs["metadatas"] = metadatas
            if embeddings:
                kwargs["embeddings"] = embeddings
            self._collection.upsert(**kwargs)
            return self._collection.count()
        except Exception as exc:
            logger.error("ChromaDB upsert failed: %s", exc)
            return -1

    def delete_by_source(self, source: str) -> None:
        """Remove all chunks whose metadata 'source' matches the given string."""
        if not self.available:
            return
        try:
            self._collection.delete(where={"source": source})
        except Exception as exc:
            logger.warning("ChromaDB delete_by_source('%s') failed: %s", source, exc)

    def clear(self) -> None:
        """Wipe the entire collection (used before re-indexing)."""
        if not self.available:
            return
        try:
            self._client.delete_collection(self.collection_name)
            self._collection = self._client.get_or_create_collection(
                name=self.collection_name,
                metadata={"hnsw:space": "cosine"},
            )
            logger.info("Collection '%s' cleared.", self.collection_name)
        except Exception as exc:
            logger.error("ChromaDB clear failed: %s", exc)

    # ── Read ───────────────────────────────────────────────────────────────

    def query(
        self,
        query_text: str,
        n_results: int = 5,
        where: Optional[dict] = None,
    ) -> List[str]:
        """
        Return the top-k most similar document chunks as plain strings.
        Falls back to an empty list on any error.
        """
        if not self.available or not query_text.strip():
            return []
        try:
            count = self._collection.count()
            if count == 0:
                return []
            actual_n = min(n_results, count)
            kwargs: dict = dict(query_texts=[query_text], n_results=actual_n)
            if where:
                kwargs["where"] = where
            results = self._collection.query(**kwargs)
            return results["documents"][0] if results["documents"] else []
        except Exception as exc:
            logger.error("ChromaDB query failed: %s", exc)
            return []

    def query_with_metadata(
        self,
        query_text: str,
        n_results: int = 5,
        where: Optional[dict] = None,
    ) -> List[dict]:
        """
        Return top-k results with both document text and metadata.
        """
        if not self.available or not query_text.strip():
            return []
        try:
            count = self._collection.count()
            if count == 0:
                return []
            actual_n = min(n_results, count)
            kwargs: dict = dict(
                query_texts=[query_text],
                n_results=actual_n,
                include=["documents", "metadatas", "distances"],
            )
            if where:
                kwargs["where"] = where
            results = self._collection.query(**kwargs)
            out = []
            for doc, meta, dist in zip(
                results["documents"][0],
                results["metadatas"][0],
                results["distances"][0],
            ):
                out.append({"text": doc, "metadata": meta, "distance": dist})
            return out
        except Exception as exc:
            logger.error("ChromaDB query_with_metadata failed: %s", exc)
            return []

    def count(self) -> int:
        if not self.available:
            return 0
        try:
            return self._collection.count()
        except Exception:
            return 0

    def collection_stats(self) -> dict:
        """
        Return a summary dict with doc count and availability flag.
        Useful for the /api/rag/status endpoint.
        """
        return {
            "collection": self.collection_name,
            "available": self.available,
            "doc_count": self.count(),
        }

    @staticmethod
    def all_stats(persist_dir: Optional[str] = None) -> dict:
        """
        Convenience: return stats for all three QA Forge collections in one call.
        """
        collections = ["audit_rules", "testgen_kb", "audit_memory"]
        result: dict = {"chromadb_available": _chroma_available, "collections": {}}
        for name in collections:
            vs = QAForgeVectorStore(collection_name=name, persist_dir=persist_dir)
            result["collections"][name] = vs.count()
        return result
