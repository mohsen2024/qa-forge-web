"""
Audit Analysis RAG — retrieves protocol rule descriptions and historical
RCA patterns to augment ExpertRCAAnalyzer prompts.
"""
import logging
from typing import Any, Dict, List, Optional

from backend.rag.vector_store import QAForgeVectorStore
from backend.rag.embedder import get_embedder

logger = logging.getLogger(__name__)

# ASIL priority map for ranking which findings to query on
_ASIL_PRIORITY = {"ASIL-D": 0, "ASIL-C": 1, "ASIL-B": 2, "ASIL-A": 3, "QM": 4}
_SEV_PRIORITY  = {"CRITICAL": 0, "ERROR": 1, "WARNING": 2, "INFO": 3}


class AuditRAG:
    """
    Two-collection retrieval system for PCAP/log audit augmentation:

    Collection 1 — 'audit_rules':
        Indexed protocol rules from protocols.json.
        Query: matches specific protocol + violation type.

    Collection 2 — 'audit_memory':
        Indexed past audit sessions staged for training.
        Query: matches similar finding patterns.
    """

    def __init__(self):
        self._rules_store  = QAForgeVectorStore("audit_rules")
        self._memory_store = QAForgeVectorStore("audit_memory")
        self._embedder     = get_embedder()

    # ── Public API ─────────────────────────────────────────────────────────

    def retrieve(
        self,
        findings: List[Dict[str, Any]],
        top_k: int = 5,
        include_memory: bool = True,
    ) -> List[str]:
        """
        Build a semantic query from the top (highest-severity) findings and
        return the most relevant chunks across both collections.

        Returns a deduplicated list of text chunks ready to be injected
        into the RCA prompt.
        """
        if not findings:
            return []

        query = self._build_query(findings)
        if not query:
            return []

        logger.debug("AuditRAG query: %s", query[:120])

        results: List[str] = []

        # 1. Protocol rules retrieval (always)
        rule_chunks = self._rules_store.query(query, n_results=min(top_k, 4))
        results.extend(rule_chunks)

        # 2. Audit memory retrieval (optional, only if trained data exists)
        if include_memory and self._memory_store.count() > 0:
            mem_chunks = self._memory_store.query(query, n_results=min(top_k, 3))
            results.extend(mem_chunks)

        # Deduplicate while preserving order
        seen, deduped = set(), []
        for chunk in results:
            key = chunk[:80]
            if key not in seen:
                seen.add(key)
                deduped.append(chunk)

        return deduped[:top_k]

    def retrieve_for_protocol(
        self,
        protocol: str,
        violation_type: str,
        top_k: int = 3,
    ) -> List[str]:
        """
        Direct protocol-specific retrieval — useful for inline rule lookups
        during log anomaly analysis.
        """
        query = f"{protocol} protocol violation: {violation_type}"
        return self._rules_store.query(
            query,
            n_results=top_k,
            where={"protocol": protocol} if protocol else None,
        )

    def is_rules_indexed(self) -> bool:
        return self._rules_store.count() > 0

    def is_memory_indexed(self) -> bool:
        return self._memory_store.count() > 0

    def stats(self) -> Dict[str, int]:
        return {
            "rules_docs": self._rules_store.count(),
            "memory_docs": self._memory_store.count(),
        }

    # ── Internal ───────────────────────────────────────────────────────────

    def _build_query(self, findings: List[Dict[str, Any]]) -> str:
        """
        Select the top 3 most critical findings and build a dense semantic
        query string that captures protocol + violation semantics.
        """
        sorted_findings = sorted(
            findings,
            key=lambda f: (
                _ASIL_PRIORITY.get(f.get("asil_impact", "QM"), 5),
                _SEV_PRIORITY.get(f.get("severity", "INFO"), 4),
            ),
        )[:3]

        parts = []
        for f in sorted_findings:
            proto   = f.get("protocol", "")
            msg     = f.get("message", "")[:100]
            cause   = f.get("root_cause", "")[:80]
            asil    = f.get("asil_impact", "")
            severity = f.get("severity", "")
            parts.append(f"{severity} {asil} {proto}: {msg}. Cause: {cause}")

        return " | ".join(parts)
