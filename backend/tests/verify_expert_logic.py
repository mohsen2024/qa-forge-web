from backend.tools.automotive_pcap.expert_engine import ExpertAnalyzer
import json

def verify_expert_system():
    print("--- 🧪 EXPERT SYSTEM LOGIC VERIFICATION ---")
    
    # 1. Initialize with dummy data
    expert = ExpertAnalyzer()
    
    # 2. Test UDS NRC Mapping (KB and Logic Engine)
    print("\n[Case 1] Testing UDS NRC 0x22 (Conditions Not Correct)...")
    # Payload for Negative Response to Service 0x2E: [0x7F, 0x2E, 0x22]
    uds_payload = b"\x7F\x2E\x22"
    expert.audit_doip(101, "192.168.1.10", "192.168.1.20", 0x8001, True, uds_payload)
    
    # 3. Test Security Violation Detection (MACsec)
    print("[Case 2] Testing MACsec Integrity Violation...")
    expert.audit_security(102, "MACsec", "IEEE 802.1AE Integrity check failed (ICV mismatch)")
    
    # 4. Test SOME/IP-SD Lifecycle (Sequence Error)
    print("[Case 3] Testing SOME/IP-SD Lifecycle (Request before Offer)...")
    # Message type 0x00 is Request
    expert.audit_someip_sd(103, "192.168.1.5", 0x12345678, 0x00)
    
    # 5. Finalize and check results
    findings = expert.finalize()
    
    print(f"\n--- 📋 VERIFICATION RESULTS ({len(findings)} Findings) ---")
    
    # Expected: 3 findings
    has_uds = any("0x22" in f["message"] and "Conditions Not Correct" in f["message"] for f in findings)
    has_macsec = any("integrity failed" in f["message"].lower() or "MACsec" in f["protocol"] for f in findings)
    has_sd = any("before Offer" in f["message"] for f in findings)
    
    for f in findings:
        print(f"[{f['severity']}] {f['protocol']}: {f['message']}")
        print(f"   ↳ Root Cause: {f['root_cause']}\n")
    
    if has_uds and has_macsec and has_sd:
        print("✅ ALL LOGIC CHECKS PASSED!")
    else:
        print("❌ MISSING REQUIRED FINDINGS")
        if not has_uds: print("  - Missing UDS NRC detection")
        if not has_macsec: print("  - Missing Security violation detection")
        if not has_sd: print("  - Missing SOME/IP-SD lifecycle detection")

if __name__ == "__main__":
    verify_expert_system()
