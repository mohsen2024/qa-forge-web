"""
Protocol-aware and general-purpose text chunker for the QA Forge RAG system.

Chunking strategies:
  - Protocol rules (from protocols.json) → one chunk per rule
  - PDF / free text → sliding window with overlap
  - Audit findings → one chunk per finding cluster
  - Test suites (JSON) → one chunk per test case
"""
import json
import logging
import re
from dataclasses import dataclass, field
from typing import Any, Dict, Generator, List, Optional

logger = logging.getLogger(__name__)

# ── Configuration ──────────────────────────────────────────────────────────────

CHUNK_SIZE    = 512   # target characters per text chunk
CHUNK_OVERLAP = 64    # overlap between consecutive chunks


@dataclass
class Chunk:
    text: str
    doc_id: str
    metadata: Dict[str, Any] = field(default_factory=dict)


# ── Utility ────────────────────────────────────────────────────────────────────

def _sliding_window(text: str, size: int = CHUNK_SIZE, overlap: int = CHUNK_OVERLAP) -> List[str]:
    """Split text into overlapping character-level windows."""
    if len(text) <= size:
        return [text]
    chunks = []
    start = 0
    while start < len(text):
        end = min(start + size, len(text))
        chunks.append(text[start:end])
        start += size - overlap
    return chunks


def _sentence_split(text: str) -> List[str]:
    """Split on sentence boundaries, respecting abbreviations."""
    parts = re.split(r'(?<=[.!?])\s+', text.strip())
    return [p for p in parts if p]


def _merge_sentences_to_chunks(sentences: List[str], size: int = CHUNK_SIZE, overlap_sentences: int = 1) -> List[str]:
    chunks, current = [], []
    current_len = 0
    for sent in sentences:
        if current_len + len(sent) > size and current:
            chunks.append(" ".join(current))
            current = current[-overlap_sentences:]
            current_len = sum(len(s) for s in current)
        current.append(sent)
        current_len += len(sent)
    if current:
        chunks.append(" ".join(current))
    return chunks


# ── Chunkers ───────────────────────────────────────────────────────────────────

class ProtocolRuleChunker:
    """
    Parses protocols.json and emits one Chunk per rule definition.

    Handles two schemas found in QA Forge's protocols.json:
      1. "rule_registry": { "CAN": [ {id, description, severity, ...}, ... ], ... }
      2. "protocols":     { "TCP": { "rule_key": { description, severity, ... }, ... }, ... }
    """

    def chunk_protocols_json(self, protocols_json_path: str) -> List[Chunk]:
        with open(protocols_json_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        chunks = []

        # ── Schema 1: rule_registry (lists of rule objects) ────────────────
        rule_registry = data.get("rule_registry", {})
        for proto_name, rule_list in rule_registry.items():
            if not isinstance(rule_list, list):
                continue
            for rule in rule_list:
                if not isinstance(rule, dict) or "_note" in rule:
                    continue
                chunks.extend(self._rule_obj_to_chunks(proto_name, rule))

        # ── Schema 2: protocols (nested key→dict rules) ────────────────────
        protocols_section = data.get("protocols", {})
        for proto_name, proto_data in protocols_section.items():
            if not isinstance(proto_data, dict):
                continue
            for rule_key, rule_val in proto_data.items():
                if not isinstance(rule_val, dict):
                    continue
                chunks.extend(self._rule_kv_to_chunks(proto_name, rule_key, rule_val))

        # ── Metadata / config blocks ──────────────────────────────────────
        for key in ("metadata", "default_cycle_times", "known_services"):
            val = data.get(key)
            if val:
                text = f"[CONFIG: {key}]\n{json.dumps(val, indent=2)}"
                chunks.append(Chunk(
                    text=text[:CHUNK_SIZE * 2],
                    doc_id=f"protocols_config_{key}",
                    metadata={"source": "protocols.json", "type": "config", "key": key},
                ))

        logger.info("ProtocolRuleChunker: produced %d chunks from protocols.json", len(chunks))
        return chunks

    def _rule_obj_to_chunks(self, proto: str, rule: dict) -> List[Chunk]:
        """Convert a rule_registry list item (has 'id' field) to a chunk."""
        rule_id     = rule.get("id", "UNKNOWN")
        description = rule.get("description", "")
        severity    = rule.get("severity", "")
        logic       = rule.get("logic", "")
        protocols   = rule.get("protocols", [proto])
        params      = rule.get("params", rule.get("conditions", {}))

        text = (
            f"[RULE: {rule_id}] Protocol: {', '.join(protocols)}\n"
            f"Description: {description}\n"
            f"Severity: {severity} | Logic: {logic}\n"
        )
        if params:
            text += f"Params: {json.dumps(params)}\n"

        doc_id = f"rule_{rule_id}".replace(" ", "_").replace("/", "_")
        return [Chunk(
            text=text.strip(),
            doc_id=doc_id,
            metadata={
                "source": "protocols.json",
                "type": "rule",
                "protocol": proto,
                "rule_id": rule_id,
                "severity": severity,
                "logic": logic,
            },
        )]

    def _rule_kv_to_chunks(self, proto: str, rule_key: str, rule: dict) -> List[Chunk]:
        """Convert a protocols-section key→dict rule to a chunk."""
        description  = rule.get("description", rule.get("message", rule_key))
        severity     = rule.get("severity", "")
        asil         = rule.get("asil", rule.get("asil_impact", ""))
        root_cause   = rule.get("root_cause", "")
        remediation  = rule.get("remediation", rule.get("mitigation", ""))
        conditions   = rule.get("conditions", rule.get("params", {}))

        text = (
            f"[RULE: {rule_key}] Protocol: {proto}\n"
            f"Description: {description}\n"
            f"Severity: {severity}"
        )
        if asil:
            text += f" | ASIL: {asil}"
        text += "\n"
        if root_cause:
            text += f"Root Cause: {root_cause}\n"
        if remediation:
            text += f"Remediation: {remediation}\n"
        if conditions:
            text += f"Conditions: {json.dumps(conditions)}\n"

        doc_id = f"rule_{proto}_{rule_key}".replace(" ", "_").replace("/", "_")
        return [Chunk(
            text=text.strip(),
            doc_id=doc_id,
            metadata={
                "source": "protocols.json",
                "type": "rule",
                "protocol": proto,
                "rule_id": rule_key,
                "severity": severity,
                "asil": asil,
            },
        )]



class TextChunker:
    """
    General-purpose chunker for free text, PDFs, and markdown documents.
    Uses sentence-aware splitting to avoid cutting mid-sentence.
    """

    def chunk_text(
        self,
        text: str,
        doc_id: str,
        metadata: Optional[Dict[str, Any]] = None,
        chunk_size: int = CHUNK_SIZE,
    ) -> List[Chunk]:
        meta = metadata or {}
        sentences = _sentence_split(text)
        raw_chunks = _merge_sentences_to_chunks(sentences, size=chunk_size)
        return [
            Chunk(
                text=chunk,
                doc_id=f"{doc_id}_c{i}",
                metadata={**meta, "chunk_index": i, "total_chunks": len(raw_chunks)},
            )
            for i, chunk in enumerate(raw_chunks)
        ]

    def chunk_file(self, path: str, doc_id: Optional[str] = None, metadata: Optional[Dict[str, Any]] = None) -> List[Chunk]:
        ext = path.lower().rsplit(".", 1)[-1]
        base_id = doc_id or path.replace("\\", "/").split("/")[-1]
        meta = {"source": path, **(metadata or {})}

        if ext == "pdf":
            text = self._extract_pdf(path)
        elif ext in ("md", "txt", "rst"):
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                text = f.read()
        elif ext == "json":
            with open(path, "r", encoding="utf-8") as f:
                text = json.dumps(json.load(f), indent=2)
        else:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                text = f.read()

        return self.chunk_text(text, base_id, meta)

    @staticmethod
    def _extract_pdf(path: str) -> str:
        """Extract text from PDF using pypdf (preferred) or pdfminer fallback."""
        try:
            from pypdf import PdfReader
            reader = PdfReader(path)
            return "\n".join(page.extract_text() or "" for page in reader.pages)
        except ImportError:
            pass
        try:
            from pdfminer.high_level import extract_text as pm_extract
            return pm_extract(path)
        except ImportError:
            logger.warning("No PDF parser found. Install 'pypdf' or 'pdfminer.six'.")
            return ""


class AuditFindingChunker:
    """
    Converts a completed ExpertAnalyzer.finalize() result dict
    into one chunk per finding group (grouped by protocol).
    Used to build the Audit Memory index from staged training data.
    """

    def chunk_audit_result(
        self,
        audit_result: Dict[str, Any],
        session_id: str,
        label: Optional[str] = None,
    ) -> List[Chunk]:
        findings = audit_result.get("findings", [])
        metrics  = audit_result.get("metrics", {})
        highest_asil = metrics.get("highest_asil", "QM")
        ais_score    = metrics.get("ais_score", 100)

        # Group findings by protocol
        groups: Dict[str, List[dict]] = {}
        for f in findings:
            proto = f.get("protocol", "UNKNOWN")
            groups.setdefault(proto, []).append(f)

        chunks = []
        for proto, group in groups.items():
            lines = [
                f"[AUDIT MEMORY — Session: {session_id}]",
                f"Protocol: {proto} | AIS Score: {ais_score} | Highest ASIL: {highest_asil}",
            ]
            if label:
                lines.append(f"Label: {label}")
            for f in group[:10]:  # cap per-protocol findings to keep chunk size sane
                lines.append(
                    f"  [{f.get('severity')}] {f.get('asil_impact','QM')} — "
                    f"{f.get('message','')} | Cause: {f.get('root_cause','')}"
                )
            text = "\n".join(lines)
            chunk_id = f"audit_{session_id}_{proto}".replace(" ", "_").replace("/", "_")
            chunks.append(Chunk(
                text=text,
                doc_id=chunk_id,
                metadata={
                    "source": "audit_memory",
                    "type": "audit_finding",
                    "session_id": session_id,
                    "protocol": proto,
                    "highest_asil": highest_asil,
                    "ais_score": ais_score,
                },
            ))

        return chunks


class TestSuiteChunker:
    """
    Converts a generated test suite (JSON) into one chunk per test case.
    Enables TestGen RAG to retrieve specific past test patterns.
    """

    def chunk_test_suite(self, suite: Dict[str, Any], doc_id: str, metadata: Optional[Dict[str, Any]] = None) -> List[Chunk]:
        chunks = []
        meta = metadata or {}
        for tc in suite.get("test_cases", []):
            text = (
                f"[TEST CASE: {tc.get('id')}] {tc.get('name','')}\n"
                f"Category: {tc.get('category','')} | ASIL: {tc.get('asil_level','')}\n"
                f"Preconditions: {tc.get('preconditions','')}\n"
                f"Steps: {tc.get('steps','')}\n"
                f"Expected: {tc.get('expected_result','')}\n"
                f"Fault Injection: {tc.get('fault_injection','N/A')}\n"
            )
            chunk_id = f"{doc_id}_{tc.get('id','tc')}".replace(" ", "_")
            chunks.append(Chunk(
                text=text.strip(),
                doc_id=chunk_id,
                metadata={
                    "source": "test_suite",
                    "type": "test_case",
                    "tc_id": tc.get("id"),
                    "category": tc.get("category"),
                    "asil": tc.get("asil_level"),
                    **meta,
                },
            ))
        return chunks
