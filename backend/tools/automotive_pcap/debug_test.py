import os
import sys
from typing import Dict, Any

# Ensure project root is in path
sys.path.append(os.getcwd())

from backend.tools.automotive_pcap.expert_engine import ExpertAnalyzer

def run_debug_test():
    print("DEBUG: Starting test execution...")
    expert = ExpertAnalyzer()
    
    print("DEBUG: Calling audit_can_timing...")
    expert.audit_can_timing(pkt_id=1, can_id=0x123, timestamp=1.0, dlc=8)
    
    print("DEBUG: Calling audit_uds (1)...")
    expert.audit_uds(pkt_id=2, src="0x7E0", dst="0x7E8", transport="ISO-TP", payload=bytes([0x7F, 0x10, 0x33]))
    
    print("DEBUG: Calling audit_doip (3)...")
    expert.audit_doip(pkt_id=3, src="192.168.0.10", dst="192.168.0.1", payload_type=0x8001, is_diagnostic=True, payload=bytes([0x10, 0x01]))
    
    print("DEBUG: Calling audit_doip (4)...")
    expert.audit_doip(pkt_id=4, src="192.168.0.10", dst="192.168.0.1", payload_type=0x0006, is_diagnostic=False)
    
    print("DEBUG: Calling audit_doip (5)...")
    expert.audit_doip(pkt_id=5, src="192.168.0.10", dst="192.168.0.1", payload_type=0x8001, is_diagnostic=True, payload=bytes([0x10, 0x01]))
    
    print("DEBUG: Calling audit_xcp...")
    expert.audit_xcp(pkt_id=6, src="10.0.0.5", dst="10.0.0.1", cmd_byte=0xFF, payload_len=8)
    
    print("DEBUG: Calling audit_dlt...")
    expert.audit_dlt(pkt_id=7, src="ECU_LOGS", log_level=3, msg_type=1)
    
    print("DEBUG: Calling audit_tls...")
    expert.audit_tls(pkt_id=8, src="OTA_SERVER", dst="GATEWAY", version="v1.2", cipher_suite="TLS_RSA_WITH_AES_128_CBC_SHA", is_alert=False)
    
    print("DEBUG: Calling finalize...")
    results = expert.finalize()
    print("DEBUG: Finalize complete. Findings count:", len(results["findings"]))
    
    print("DEBUG: SUCCESS. All calls completed.")

if __name__ == "__main__":
    try:
        run_debug_test()
    except Exception as e:
        import traceback
        traceback.print_exc()
        exit(1)
