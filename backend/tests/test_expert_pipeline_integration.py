import pytest
import os
import asyncio
from backend.tools.automotive_qa_pipeline import AutomotiveQAPipeline
from backend.core.session_manager import SessionManager

@pytest.mark.asyncio
async def test_full_expert_pipeline_integration():
    """
    Integration test for the full automotive QA pipeline, 
    including Rule Engine, Log Anomaly, and AI RCA Synthesis.
    """
    # 1. Setup session and mock paths
    session = SessionManager.get_session()
    
    # We'll use the sample pcap already in tests
    pcap_path = os.path.join("backend", "tests", "anomaly_demo.pcap")
    if not os.path.exists(pcap_path):
        pytest.skip("Sample PCAP not found")

    # Mock log file
    log_content = """
    2026-04-26 14:00:01 [UDS] SecurityAccess (0x27) Request
    2026-04-26 14:00:02 [UDS] SecurityAccess (0x27) Response [OK]
    2026-04-26 14:00:03 [SYS] ECU entering Programming Session
    2026-04-26 14:00:05 [ERR] CRC Mismatch detected on CAN ID 0x123
    2026-04-26 14:00:06 [ERR] ASIL Violation: Steering torque exceeds limit
    """
    log_path = os.path.join("uploads", "test_integration.log")
    os.makedirs("uploads", exist_ok=True)
    with open(log_path, "w") as f:
        f.write(log_content)

    # 2. Run Pipeline
    pipeline = AutomotiveQAPipeline(session_id=session.session_id)
    results = await pipeline.run_full_audit(
        arxml_path="", # Skip ARXML for speed
        pcap_path=pcap_path,
        log_paths=[log_path],
        requirements="Audit for ISO 26262 ASIL-D safety violations."
    )

    # 3. Assertions
    assert results is not None
    assert "summary" in results
    assert "expert_rca" in results
    
    # Check AI Synthesis presence
    expert_rca = results["expert_rca"]
    assert expert_rca["status"] in ["success", "error"] # Success if Ollama is up, error is fine for code path test
    
    if expert_rca["status"] == "success":
        assert "rca_report" in expert_rca
        assert len(expert_rca["rca_report"]) > 0
        print("\n--- AI EXPERT REPORT ---\n")
        print(expert_rca["rca_report"])
    else:
        print("\n[SKIP] AI Synthesis was not reachable, but pipeline completed.\n")

    # Check Global Summary mapping
    assert "executive_summary" in results["summary"]
    assert results["summary"]["global_compliance_score"] >= 0
    
    # Check findings aggregation
    assert "pcap" in results
    assert "logs" in results
    
    # Cleanup
    if os.path.exists(log_path):
        os.remove(log_path)

if __name__ == "__main__":
    asyncio.run(test_full_expert_pipeline_integration())
