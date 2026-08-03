from backend.tools.automotive_pcap.expert_engine import ExpertAnalyzer

def test_expert_logic():
    expert = ExpertAnalyzer()
    
    # 1. Test TCP Retransmission
    print("Testing TCP Audit...")
    expert.audit_tcp(1, "192.168.1.1", 1000, "192.168.1.2", 80, 100, 0, 50, "S")
    expert.audit_tcp(2, "192.168.1.1", 1000, "192.168.1.2", 80, 100, 0, 50, "S") # Dupe
    
    # 2. Test DoIP Violation (Diagnostic before Activation)
    print("Testing DoIP Audit...")
    expert.audit_doip(3, "192.168.1.1", "192.168.1.2", 0x8001, True)
    
    # 3. Test SOME/IP Violation (Message before Offer)
    print("Testing SOME/IP Audit...")
    expert.audit_someip_sd(4, "192.168.1.1", 0x12345678, 0x00) # Request
    
    result = expert.finalize(total_packets=10)
    findings = result["findings"]
    print(f"Total Findings: {len(findings)}")
    for f in findings:
        print(f"[{f['severity']}] {f['protocol']}: {f['message']}")

    severities = [f["severity"] for f in findings]
    assert any(s == "WARNING" for s in severities), "Expected at least one WARNING finding"
    assert any(s == "CRITICAL" for s in severities), "Expected at least one CRITICAL finding"
    print("✅ Logic Check Passed!")

if __name__ == "__main__":
    test_expert_logic()
