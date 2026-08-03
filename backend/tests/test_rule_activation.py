import json
import os
import sys
from typing import Dict, Any

# Ensure we can import from backend
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from backend.tools.automotive_pcap.rule_interpreter import AutomotiveRuleInterpreter

def test_rule_activation():
    kb_path = "backend/knowledge/protocols.json"
    print(f"--- ASCERTAINING RULE ACTIVATION ---")
    print(f"Loading KB: {kb_path}")
    
    with open(kb_path, "r", encoding="utf-8") as f:
        kb = json.load(f)
    
    interpreter = AutomotiveRuleInterpreter(kb)
    
    # 🧪 TEST CASE 1: CAN Bus Off (logic: counter_threshold)
    # Rule: CAN_V002, threshold: 1, count_name: bus_off_count
    print("\n[Test 1] Simulating CAN Bus Off (Rule: CAN_V002)")
    packet_can = {
        "pkt_id": 101,
        "bus_off_count": 2, # Threshold is 1
        "stream_id": "CAN_BUS_0"
    }
    # counter_threshold needs 2 hits in window to trigger (usually) 
    # but let's check the KB logic. 
    # Actually, CAN_V002 in KB has threshold 1.
    
    # Run evaluation twice to trigger counter (counter usually tracks frequency)
    findings = interpreter.evaluate("CAN", packet_can, timestamp=1.0)
    findings += interpreter.evaluate("CAN", packet_can, timestamp=1.1)
    
    if any(f["rule_id"] == "CAN_V002" for f in findings):
        print("[PASS] SUCCESS: CAN_V002 activated correctly.")
    else:
        print("[FAIL] FAILURE: CAN_V002 failed to activate.")

    # 🧪 TEST CASE 2: UDS Unexpected Session (logic: field_validation)
    # Let's find a UDS rule in the registry
    print("\n[Test 2] Simulating UDS Violation")
    uds_rules = kb.get("rule_registry", {}).get("UDS", [])
    if uds_rules:
        target_rule = uds_rules[0]
        rid = target_rule.get("id")
        logic = target_rule.get("logic")
        print(f"Targeting Rule: {rid} (Logic: {logic})")
        
        # Create a packet that matches the rule's trigger
        # Most UDS rules check response_code or session
        packet_uds = {
            "pkt_id": 202,
            "stream_id": "UDS_STREAM",
            "response_code": "0x7F", # Negative Response
            "service_id": "0x10"
        }
        
        # We might need to tailor the packet fields to the specific rule
        findings = interpreter.evaluate("UDS", packet_uds, timestamp=2.0)
        if findings:
            print(f"[PASS] SUCCESS: Rules activated for UDS. Finding ID: {findings[0]['rule_id']}")
        else:
            print("[WARN] NOTE: Generic UDS packet didn't trigger rule 0. Rule might have specific requirements.")
    else:
        print("[FAIL] FAILURE: No UDS rules found in registry.")

    # 🧪 TEST CASE 4: LIN Sync Error (Rule: LIN_V001)
    print("\n[Test 4] Simulating LIN Sync Error (Rule: LIN_V001)")
    packet_lin = {
        "pkt_id": 404,
        "sync_byte": "0x55", # Correct sync but let's assume we have a rule for mismatch or presence
        "stream_id": "LIN_STREAM_0"
    }
    # Let's find the exact rule from registry
    lin_rules = interpreter.rule_index.get("LIN", [])
    if lin_rules:
        findings = interpreter.evaluate("LIN", packet_lin, timestamp=4.0)
        if findings:
            print(f"[PASS] SUCCESS: LIN rules activated. Finding: {findings[0]['rule_id']} - {findings[0].get('message')}")
        else:
            print("[WARN] NOTE: Generic LIN packet didn't trigger rule. Check logic requirements.")
    else:
        print("[FAIL] FAILURE: No LIN rules found.")

    # 🧪 TEST CASE 5: ARP Spoofing (Rule: ARP_V001)
    print("\n[Test 5] Simulating ARP Logic (Rule: ARP_V001)")
    packet_arp = {
        "pkt_id": 505,
        "ip_address": "192.168.1.1",
        "mac_address": "00:11:22:33:44:55",
        "stream_id": "GLOBAL_ARP"
    }
    findings = interpreter.evaluate("ARP", packet_arp, timestamp=5.0)
    if findings:
         print(f"[PASS] SUCCESS: ARP rules activated. Finding: {findings[0]['rule_id']}")
    else:
         print("[WARN] NOTE: ARP packet didn't trigger rule. Check logic.")

    # 🧪 TEST CASE 6: IP TTL Violation (Rule: IP_V001)
    print("\n[Test 6] Simulating IP TTL Logic (Rule: IP_V001)")
    packet_ip = {
        "pkt_id": 606,
        "ttl": 1, # Usually triggers a rule if threshold is higher
        "stream_id": "IP_STREAM"
    }
    findings = interpreter.evaluate("IP", packet_ip, timestamp=6.0)
    if findings:
         print(f"[PASS] SUCCESS: IP rules activated. Finding: {findings[0]['rule_id']}")
    else:
         print("[WARN] NOTE: IP packet didn't trigger rule.")

if __name__ == "__main__":
    test_rule_activation()
