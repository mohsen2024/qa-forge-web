import os
import sys
from typing import Dict, Any

# Ensure project root is in path
sys.path.append(os.getcwd())

from backend.tools.automotive_pcap.expert_engine import ExpertAnalyzer

def run_comprehensive_test():
    print("=== AUTOMOTIVE EXPERT ENGINE COMPREHENSIVE TEST ===")
    expert = ExpertAnalyzer()
    
    # 1. Test CAN-FD Timing/DLC (L2)
    print("\n[L2] Testing CAN Timing/DLC...")
    expert.audit_can_timing(pkt_id=1, can_id=0x123, timestamp=1.0, dlc=8)
    
    # 2. Test ISO-TP Reassembly & UDS (L4/L7)
    print("[L4/L7] Testing ISO-TP Reassembly -> UDS NRC...")
    # Protocol Isolation: This should NOT trigger DoIP violations
    expert.audit_uds(pkt_id=2, src="0x7E0", dst="0x7E8", transport="ISO-TP", payload=bytes([0x7F, 0x10, 0x33]))
    
    # 3. Test DoIP Lifecycle (L7)
    print("[L7] Testing DoIP Routing Activation...")
    # This SHOULD trigger a violation because we haven't sent activation yet
    expert.audit_doip(pkt_id=3, src="192.168.0.10", dst="192.168.0.1", payload_type=0x8001, payload=bytes([0x10, 0x01]))
    
    # Now Activate (0x0006 is Routing Activation Response)
    # We simulate a successful activation response (0x10 at byte index 4)
    activation_payload = bytes([0, 0, 0, 0, 0x10])
    expert.audit_doip(pkt_id=4, src="192.168.0.10", dst="192.168.0.1", payload_type=0x0006, payload=activation_payload)
    # This should now be fine
    expert.audit_doip(pkt_id=5, src="192.168.0.10", dst="192.168.0.1", payload_type=0x8001, payload=bytes([0x10, 0x01]))
    
    # 4. Test New Scalable Protocols (XCP, DLT, TLS)
    print("[L7] Testing XCP / DLT / TLS Auditors...")
    expert.audit_xcp(pkt_id=6, src="10.0.0.5", dst="10.0.0.1", cmd_byte=0xFF, payload_len=8) # CONNECT
    expert.audit_dlt(pkt_id=7, src="ECU_LOGS", log_level=3, msg_type=1)
    expert.audit_tls(pkt_id=8, src="OTA_SERVER", dst="GATEWAY", version="v1.2", cipher_suite="TLS_RSA_WITH_AES_128_CBC_SHA", is_alert=False)
    
    # 5. Finalize and Validate Reports
    print("\n=== GENERATING FINAL AUDIT REPORT ===")
    results = expert.finalize()
    findings = results["findings"]
    metrics = results["metrics"]
    
    print(f"Total Findings Found: {len(findings)}")
    print(f"AIS Score: {metrics['ais_score']}")
    print(f"Highest ASIL: {metrics['highest_asil']}")
    
    # Specific assertions
    passed = True
    
    # Check for DoIP Violation on pkt 3
    if not any(f["packet_id"] == 3 and "Routing Activation" in f["message"] for f in findings):
        print("[-] FAILED: DoIP Routing Activation violation not detected.")
        passed = False
    else:
        print("[+] SUCCESS: DoIP Routing Activation correctly enforced.")

    # Check for UDS NRC on pkt 2
    if not any(f["packet_id"] == 2 and "Security Access Denied" in f["message"] and "UDS" in f["protocol"] for f in findings):
        print("[-] FAILED: UDS NRC (0x33) not resolved correctly.")
        passed = False
    else:
        print("[+] SUCCESS: UDS NRC 0x33 resolved via relocated Knowledge Base.")
        
    # Check for lack of DoIP violation on pkt 2 (Isolation)
    if any(f["packet_id"] == 2 and "DoIP" in f["protocol"] for f in findings):
        print("[-] FAILED: Protocol Mismatch! ISO-TP triggered DoIP findings.")
        passed = False
    else:
        print("[+] SUCCESS: Protocol Isolation verified (ISO-TP is clean of DoIP findings).")

    if passed:
        print("\n[***] ALL EXPERT SYSTEM TESTS PASSED [***]")
    else:
        print("\n[!!!] EXPERT SYSTEM TESTS FAILED [!!!]")
    
    return passed

if __name__ == "__main__":
    if run_comprehensive_test():
        exit(0)
    else:
        exit(1)
