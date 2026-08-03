from backend.tools.automotive_pcap.expert_engine import ExpertAnalyzer

def test_phase2_diagnostics():
    print("Testing Phase 2 Expanded Diagnostics...")
    
    # 1. Setup ARXML context
    arxml_ctx = {
        "network_nodes": [
            {"name": "Engine_Ctrl", "can_id": 0x123, "byte_length": 8},
            {"name": "Gateway_ECU", "can_id": 0x456, "byte_length": 64}
        ],
        "someip_services": [
            {"service_id": 0x1001, "name": "VehicleSpeedService"}
        ]
    }
    
    analyzer = ExpertAnalyzer()
    analyzer.logic.set_arxml_context(arxml_ctx)
    
    # 2. Test UDS Session Violation (WriteData 0x2E in Default Session 0x01)
    # sid=0x2E, sub_fn=0x01, is_response=False
    analyzer.uds_state.update("ECU_1", 0x2E, 0x01, False)
    # The update method returns violations directly in the new implementation
    violations = analyzer.uds_state.update("ECU_1", 0x2E, 0x01, False)
    print(f"UDS Violations: {violations}")
    assert any("service_sid_illegal_in_session" in v for v in violations)
    
    # 3. Test CAN-FD Padding Violation (64 bytes with 0x00)
    # can_id=0x456, payload=64 bytes of 0x00
    pkt_id = 99
    payload_bad = b'\x00' * 64
    analyzer.audit_can_fd(pkt_id, 0x456, payload_bad, brs=True)
    
    print(f"Expert Findings: {len(analyzer.findings)}")
    # Finding 1: Undefined CAN ID (Wait, 0x456 is defined)
    # Finding 2: Padding Violation
    
    # Verify ECU Name Injection
    padding_finding = next(f for f in analyzer.findings if "Padding Violation" in f['message'])
    print(f"Padding Finding Message: {padding_finding['message']}")
    assert "[Gateway_ECU]" in padding_finding['message']
    
    print("[SUCCESS] Phase 2 Diagnostics verified (UDS, CAN-FD, ARXML Correlation).")

if __name__ == "__main__":
    test_phase2_diagnostics()
