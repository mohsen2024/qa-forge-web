import os
import sys
import traceback
from typing import Dict, Any

# Ensure project root is in path
sys.path.append(os.getcwd())

from backend.tools.automotive_pcap.expert_engine import ExpertAnalyzer

def run_debug_test():
    print("--- STARTING VERBOSE DEBUG TEST ---")
    try:
        expert = ExpertAnalyzer()
        print("[1] Initialized ExpertAnalyzer")
        
        print("[2] Calling audit_can_timing...")
        expert.audit_can_timing(pkt_id=1, can_id=0x123, timestamp=1.0, dlc=8)
        
        print("[3] Calling audit_uds (NRC 0x33)...")
        # [0x7F, 0x10, 0x33] -> NRC (0x7F), SID (0x10), NRC Code (0x33)
        expert.audit_uds(pkt_id=2, src="0x7E0", dst="0x7E8", transport="ISO-TP", payload=bytes([0x7F, 0x10, 0x33]))
        
        print("[4] Calling audit_doip (Diagnostic Request)...")
        # [0x10, 0x01] -> Diagnostic request
        expert.audit_doip(pkt_id=3, src="192.168.0.10", dst="192.168.0.1", payload_type=0x8001, is_diagnostic=True, payload=bytes([0x10, 0x01]))
        
        print("[5] Calling audit_doip (Routing Activation Response OK)...")
        expert.audit_doip(pkt_id=4, src="192.168.0.10", dst="192.168.0.1", payload_type=0x0006, is_diagnostic=False)
        
        print("[6] Calling audit_xcp...")
        expert.audit_xcp(pkt_id=6, src="10.0.0.5", dst="10.0.0.1", cmd_byte=0xFF, payload_len=8)
        
        print("[7] Calling finalize...")
        results = expert.finalize()
        print(f"[8] Finalize done. Findings: {len(results['findings'])}")
        
        print("--- DEBUG TEST COMPLETED SUCCESSFULLY ---")
        
    except Exception as e:
        print("\n!!! CRASH DETECTED !!!")
        traceback.print_exc()
        sys.exit(1)

if __name__ == "__main__":
    run_debug_test()
