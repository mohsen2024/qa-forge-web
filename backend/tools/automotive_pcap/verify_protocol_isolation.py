from backend.tools.automotive_pcap.expert_engine import ExpertAnalyzer

def verify():
    print("Testing Protocol Isolation: UDS-over-CAN (ISO-TP) vs DoIP...")
    
    # Initialize Expert Analyzer
    expert = ExpertAnalyzer()
    
    # 1. Simulate a UDS Positive Response over CAN (ISO-TP Reassembled)
    print("Feeding UDS-over-CAN payload...")
    expert.audit_uds(pkt_id=10, src="0x7E0", dst="0x7E8", transport="ISO-TP", payload=bytes([0x50, 0x01]))
    
    # 2. Check for findings
    results = expert.finalize()
    findings = results["findings"]
    
    print(f"Total findings after UDS-over-CAN positive response: {len(findings)}")
    for f in findings:
        print(f"  [{f['severity']}] {f['protocol']}: {f['message']}")
        if "Unauthorized Diagnostic Message" in f['message'] and f['protocol'] == "DoIP":
            print("FAILED: False positive detected! ISO-TP triggered DoIP violation.")
            return False
            
    # 3. Simulate a UDS Negative Response over CAN
    print("Feeding UDS-over-CAN NRC 0x33...")
    expert.audit_uds(pkt_id=20, src="0x7E0", dst="0x7E8", transport="ISO-TP", payload=bytes([0x7F, 0x10, 0x33]))
    
    results = expert.finalize()
    findings = results["findings"]
    
    # Verify NRC lookup correctly uses relocated KB
    nrc_found = False
    for f in findings:
        if "Security Access Denied" in f['message'] and "UDS" in f['protocol']:
            print(f"SUCCESS: NRC lookup correctly resolved: {f['message']}")
            nrc_found = True
            
    if not nrc_found:
        print("FAILED: UDS NRC lookup failed for non-DoIP transport.")
        return False

    # 4. Verify DoIP STILL works (Negative verification)
    print("Feeding DoIP Diagnostic without Activation...")
    expert.audit_doip(pkt_id=30, src="192.168.1.1", dst="172.31.0.1", payload_type=0x8001, is_diagnostic=True, payload=bytes([0x10, 0x01]))
    
    results = expert.finalize()
    doip_violation = False
    for f in results["findings"]:
        if f["packet_id"] == 30 and "Routing Activation Missing" in f["message"]:
            print("SUCCESS: DoIP-specific violation correctly triggered for DoIP traffic.")
            doip_violation = True
    
    if not doip_violation:
        print("FAILED: DoIP security logic lost during refactor.")
        return False

    print("PROTOCOL ISOLATION VERIFIED.")
    return True

if __name__ == "__main__":
    if verify():
        exit(0)
    else:
        exit(1)
