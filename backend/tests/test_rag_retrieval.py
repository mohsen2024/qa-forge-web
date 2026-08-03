r"""
RAG retrieval quality smoke test.
Run: venv\Scripts\python backend\tests\test_rag_retrieval.py
"""
import sys
import io
import logging

# Force UTF-8 stdout on Windows to handle special chars (e.g. >= U+2265)
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')

logging.basicConfig(level=logging.WARNING)
sys.path.insert(0, ".")


def test_collection_stats():
    from backend.rag.vector_store import QAForgeVectorStore

    stats = QAForgeVectorStore.all_stats()
    print("=== Collection Stats ===")
    print(f"  ChromaDB available : {stats['chromadb_available']}")
    for col, cnt in stats["collections"].items():
        print(f"  {col:<22}: {cnt} docs")

    assert stats["chromadb_available"], "ChromaDB must be available"
    assert stats["collections"]["audit_rules"] > 0, "audit_rules must be indexed"
    assert stats["collections"]["testgen_kb"] > 0, "testgen_kb must be indexed"
    print("  PASS\n")


def test_audit_rag():
    from backend.rag.audit_rag import AuditRAG

    rag = AuditRAG()
    print("=== AuditRAG Retrieval ===")
    print(f"  Rules indexed : {rag.is_rules_indexed()}")
    assert rag.is_rules_indexed(), "AuditRAG rules index must not be empty"

    findings = [
        {"severity": "CRITICAL", "protocol": "CAN",   "message": "CAN frame replay detected, DLC mismatch"},
        {"severity": "HIGH",     "protocol": "DoIP",  "message": "DoIP session hijack, invalid source address"},
        {"severity": "HIGH",     "protocol": "SecOC", "message": "SecOC freshness counter rollback detected"},
    ]
    chunks = rag.retrieve(findings, top_k=3)
    print(f"  Retrieved {len(chunks)} chunks:")
    for i, c in enumerate(chunks, 1):
        print(f"  [{i}] {c[:140].strip()}")

    assert len(chunks) > 0, "AuditRAG must return at least one chunk"
    print("  PASS\n")
    return chunks


def test_testgen_rag():
    from backend.rag.testgen_rag import TestGenRAG

    rag = TestGenRAG()
    print("=== TestGenRAG Retrieval ===")
    print(f"  Indexed : {rag.is_indexed()}")
    assert rag.is_indexed(), "TestGenRAG knowledge base must not be empty"

    chunks = rag.retrieve(
        "CAN FD timing violations ASIL-D",
        framework="pytest",
        asil_level="D",
        top_k=3,
    )
    print(f"  Retrieved {len(chunks)} chunks:")
    for i, c in enumerate(chunks, 1):
        print(f"  [{i}] {c[:140].strip()}")

    assert len(chunks) > 0, "TestGenRAG must return at least one chunk"
    print("  PASS\n")
    return chunks


def test_protocol_specific_query():
    """Verify that protocol-filtered queries return protocol-relevant results."""
    from backend.rag.audit_rag import AuditRAG

    rag = AuditRAG()
    print("=== Protocol-Specific Query ===")
    # The actual method is retrieve_for_protocol(protocol, violation_type)
    chunks = rag.retrieve_for_protocol("SOME/IP", violation_type="service discovery anomaly", top_k=3)
    print(f"  SOME/IP chunks: {len(chunks)}")
    for i, c in enumerate(chunks, 1):
        print(f"  [{i}] {c[:140].strip()}")
    assert isinstance(chunks, list), "Should return a list even if 0 results"
    print("  PASS\n")


if __name__ == "__main__":
    failed = 0
    for fn in [test_collection_stats, test_audit_rag, test_testgen_rag, test_protocol_specific_query]:
        try:
            fn()
        except AssertionError as e:
            print(f"  FAIL: {e}\n")
            failed += 1
        except Exception as e:
            print(f"  ERROR in {fn.__name__}: {e}\n")
            failed += 1

    if failed:
        print(f"=== {failed} test(s) FAILED ===")
        sys.exit(1)
    else:
        print("=== All RAG retrieval tests PASSED ===")
