
import json
import sys
import os

# Add the project root to sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from backend.tools.automotive_pcap.rule_interpreter import AutomotiveRuleInterpreter

def test_specific_rules():
    with open("backend/knowledge/protocols.json", "r", encoding="utf-8") as f:
        kb = json.load(f)
    
    interp = AutomotiveRuleInterpreter(kb)
    
    # 1. Test TLS_V001 Handshake Failed (alert_detection)
    # Target: alert_level=fatal
    rule_tls = next(r for r in kb["rule_registry"]["TLS"] if r["id"] == "TLS_V001")
    pkt_tls = {"alert_level": "fatal", "pkt_id": 1, "timestamp": 1000.0}
    findings_tls = interp.evaluate("TLS", pkt_tls, timestamp=1000.0)
    print(f"TLS_V001 (Handshake Failed) - Findings: {[f['rule_id'] for f in findings_tls]}")
    
    # 2. Test CAN_V004 (field_mismatch)
    # Rule: params={'field': 'can_id', 'reference': 'frame_id'}
    rule_can = next(r for r in kb["rule_registry"]["CAN"] if r["id"] == "CAN_V004")
    pkt_can = {"can_id": 0x123, "frame_id": 0x456, "pkt_id": 2, "timestamp": 1001.0}
    findings_can = interp.evaluate("CAN", pkt_can, timestamp=1001.0)
    print(f"CAN_V004 (Field Mismatch) - Findings: {[f['rule_id'] for f in findings_can]}")

    # 3. Test ETH_V008 (duplicate_detection / conflict_detection)
    # This rule is likely mapped to _eval_duplicate or _eval_simple_duplicate
    # It usually checks if the same key has conflicting data or is just a repeat.
    # Check what logic it uses:
    rule_eth = next(r for r in kb["rule_registry"]["GLOBAL"] if r["id"] == "ETH_V008")
    print(f"ETH_V008 Logic: {rule_eth['logic']}, Params: {rule_eth.get('params')}")

if __name__ == "__main__":
    test_specific_rules()
