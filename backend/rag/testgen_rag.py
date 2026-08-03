"""
Test Case Generation RAG — retrieves relevant ISO 26262 clauses,
AUTOSAR patterns, and past test suites to augment TestGen prompts.
"""
import logging
from typing import Any, Dict, List, Optional

from backend.rag.vector_store import QAForgeVectorStore

logger = logging.getLogger(__name__)


class TestGenRAG:
    """
    Knowledge-augmented retrieval for the test case generator.

    Collection 'testgen_kb':
        - ISO 26262 / ASPICE knowledge base (automotive_qa_kb.md)
        - Protocol rule descriptions from protocols.json
        - Past test suites staged for training

    Usage:
        rag = TestGenRAG()
        chunks = rag.retrieve(content, framework, asil_level)
        prompt = PromptLibrary.build_test_gen_prompt(..., retrieved_chunks=chunks)
    """

    COLLECTION = "testgen_kb"

    def __init__(self):
        self._store = QAForgeVectorStore(self.COLLECTION)

    # ── Public API ─────────────────────────────────────────────────────────

    def retrieve(
        self,
        input_text: str,
        framework: str = "",
        asil_level: str = "",
        top_k: int = 5,
    ) -> List[str]:
        """
        Retrieve the most relevant knowledge chunks for a test generation request.
        Returns a list of text snippets to be inserted into the prompt.
        """
        if not self._store.count():
            logger.debug("TestGenRAG: knowledge base is empty — run ingestion first.")
            return []

        query = self._build_query(input_text, framework, asil_level)
        logger.debug("TestGenRAG query: %s", query[:120])
        return self._store.query(query, n_results=top_k)

    def retrieve_by_protocol(
        self,
        protocol: str,
        asil_level: str = "",
        top_k: int = 4,
    ) -> List[str]:
        """Protocol-targeted retrieval — e.g. 'DoIP ASIL-B fault injection patterns'."""
        query = f"{protocol} test cases fault injection"
        if asil_level:
            query = f"{asil_level} {query}"
        return self._store.query(query, n_results=top_k)

    def is_indexed(self) -> bool:
        return self._store.count() > 0

    def stats(self) -> Dict[str, int]:
        return {"testgen_kb_docs": self._store.count()}

    # ── Internal ───────────────────────────────────────────────────────────

    @staticmethod
    def _build_query(input_text: str, framework: str, asil_level: str) -> str:
        """
        Build a targeted semantic query from the user's input and generation parameters.
        Truncates to avoid embedding model input limits.
        """
        # Take first 300 chars of the input as the semantic seed
        seed = input_text.strip()[:300]
        parts = [seed]
        if asil_level:
            parts.append(f"ASIL {asil_level} safety requirements fault injection")
        if framework:
            parts.append(f"{framework} automotive test automation")
        parts.append("ISO 26262 test strategy boundary value negative test")
        return " ".join(parts)
