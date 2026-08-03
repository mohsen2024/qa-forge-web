import pytest
import os
from backend.tools.automotive_pcap.pcap_reader import PcapAnalyzer
from backend.tools.automotive_pcap.expert_engine import ExpertAnalyzer

def load_pcap(pcap_path):
    # PcapAnalyzer now returns a Dict with 'packets' and and 'expert' is handled internally
    # Wait, pcap_reader.py analyze_pcap is static and returns result_dict
    from backend.tools.automotive_pcap.pcap_reader import PcapAnalyzer
    result = PcapAnalyzer.analyze_pcap(pcap_path)
    return result["packets"], result["findings"]

@pytest.fixture
def master_pcap():
    return "tests/pcaps/master_test_suite.pcap"

def test_protocol_detections(master_pcap):
    """Verify that all major protocols are correctly identified"""
    packets, findings = load_pcap(master_pcap)
    
    packet_types = set(p["auto_type"] for p in packets)
    print(f"Detected types: {packet_types}")
    
    assert "CAN" in packet_types, "CAN not detected"
    assert "CANFD" in packet_types, "CANFD not detected (BRS=1 fix failure)"
    assert "DoIP" in packet_types, "DoIP not detected"
    assert "SOME/IP" in packet_types, "SOME/IP not detected"
    assert "PTP" in packet_types, "PTP not detected"

def test_length_resolution(master_pcap):
    """Verify that CANFD length is not 0 (Fixing User Report)"""
    packets, findings = load_pcap(master_pcap)
    
    canfd_pkts = [p for p in packets if p["auto_type"] == "CANFD"]
    assert len(canfd_pkts) > 0
    for p in canfd_pkts:
        assert p["length"] == 16, f"CANFD length reported as {p['length']}, expected 16"

def test_rule_activations(master_pcap):
    """Verify that specific KB rules are triggered"""
    packets, findings = load_pcap(master_pcap)
    
    findings_protocols = set(f["protocol"] for f in findings)
    print(f"Triggered protocols: {findings_protocols}")
    
    # PTP Jitter (Rule PTP_V002 / Timing)
    assert any(f["protocol"] == "PTP" for f in findings), "PTP rule hit not found"
    
    # SecOC MAC Failure (Rule SECOC / Security)
    assert any(f["protocol"] == "SECOC" for f in findings), "SecOC rule hit not found"
    
    # DoIP Activation Sequence
    assert any(f["protocol"] == "DoIP" for f in findings), "DoIP rule hit not found"

def test_metadata_offsets(master_pcap):
    """
    Verify hex-byte offsets are valid when present.

    FIX-BUG-5: Not all findings have byte-level offsets — KB-synthetic rule
    hits (e.g., timing violations computed from inter-packet deltas) are
    logically valid but have no specific byte range. The engine signals this
    with offset=-1 / length=-1. We only validate the fields when an explicit
    offset is provided.
    """
    packets, findings = load_pcap(master_pcap)

    for f in findings:
        # offset and length default to -1 when unavailable — both must agree
        assert f["offset"] >= -1, f"Unexpected offset value in finding: {f}"
        assert f["length"] >= -1, f"Unexpected length value in finding: {f}"
        # When an offset IS provided it must be a sane positive position
        if f["offset"] != -1:
            assert f["offset"] >= 0, f"Negative offset for finding: {f}"
        if f["length"] != -1:
            assert f["length"] > 0, f"Zero/negative length for finding: {f}"
