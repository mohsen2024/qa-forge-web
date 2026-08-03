import os
import sys
from typing import Dict, Any

# Ensure project root is in path
sys.path.append(os.getcwd())

from backend.tools.automotive_pcap.expert_engine import ExpertAnalyzer

def test_vlan_mismatch():
    print("--- TESTING VLAN MISMATCH LOGIC ---")
    expert = ExpertAnalyzer()
    
    # CASE 1: No ARXML, VLAN is present
    print("[1] Testing with VLAN 10, no ARXML context...")
    expert.logic.arxml_context = {}
    findings = expert.logic.audit_ethernet(pkt_id=1, src="192.168.1.10", dst="192.168.1.1", vlan=10, protocol="TCP", data_fields={})
    print(f"    Findings count: {len(findings)}")
    # Should be 0 because we only trigger on MISMATCH now, and no expectation is defined.
    
    # CASE 2: ARXML matches VLAN
    print("[2] Testing with VLAN 10, ARXML matches...")
    expert.logic.arxml_context = {"vlan_mapping": {"192.168.1.10": 10}}
    findings = expert.logic.audit_ethernet(pkt_id=2, src="192.168.1.10", dst="192.168.1.1", vlan=10, protocol="TCP", data_fields={})
    print(f"    Findings count: {len(findings)}")
    # Should be 0
    
    # CASE 3: ARXML MISMATCHES VLAN
    print("[3] Testing with VLAN 10, ARXML expects VLAN 20...")
    expert.logic.arxml_context = {"vlan_mapping": {"192.168.1.10": 20}}
    findings = expert.logic.audit_ethernet(pkt_id=3, src="192.168.1.10", dst="192.168.1.1", vlan=10, protocol="TCP", data_fields={})
    print(f"    Findings count: {len(findings)}")
    for f in findings:
        print(f"    TRIGGERED: {f['rule_id']} - {f['message']}")
    
    print("--- TEST COMPLETED ---")

if __name__ == "__main__":
    test_vlan_mismatch()
