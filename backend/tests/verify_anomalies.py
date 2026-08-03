from backend.tools.automotive_pcap.pcap_reader import PcapAnalyzer
import os
import json

def verify_anomalies():
    print("--- 🔬 E2E ANOMALY DETECTION VERIFICATION ---")
    
    pcap_path = "backend/tests/anomaly_demo.pcap"
    if not os.path.exists(pcap_path):
        print(f"❌ Error: Test PCAP not found at {pcap_path}. Run generate_test_pcap.py first.")
        return

    # 1. Run Analysis
    print(f"Analyzing {pcap_path}...")
    results = PcapAnalyzer.analyze_pcap(pcap_path)
    
    findings = results.get("findings", [])
    print(f"Total findings detected: {len(findings)}")
    
    # Expected Anomalies in demo pcap:
    # 1. CAN Timing (0x123)
    # 2. UDS NRC 0x31 (on CAN)
    # 3. SecOC Structural (Missing MAC)
    # 4. DoIP Routing Rejection
    
    expected_signatures = [
        "Cycle Time Violation (0x123)",
        "NRC 0x31",
        "SecOC Violation",
        "Security Violation: General Reject" # Placeholder for DoIP
    ]
    
    detected_sigs = [f["message"] for f in findings]
    
    all_passed = True
    for sig in expected_signatures:
        found = any(sig in ds for ds in detected_sigs)
        status = "✅" if found else "❌"
        print(f"  {status} {sig}")
        if not found: all_passed = False
        
    # Check Hex/Field presence
    if results["packets"][0].get("raw_hex") and results["packets"][0].get("fields"):
        print("  ✅ Deep Inspection Payload (Hex/Fields) Presence Verified.")
    else:
        print("  ❌ Deep Inspection Payload Missing.")
        all_passed = False

    if all_passed:
        print("\n🚀 100% VERIFIED: All anomalies and inspector features are operational!")
    else:
        print("\n⚠️ VERIFICATION FAILED: Some anomalies were not detected. Review expert_logic.py.")

if __name__ == "__main__":
    verify_anomalies()
