import json
import os
import sys

# Ensure we can import from backend
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from backend.tools.automotive_pcap.rule_interpreter import AutomotiveRuleInterpreter

def run_perfect_test():
    kb_path = "backend/knowledge/protocols.json"
    print(f"=== FINAL DIAGNOSTIC RULE VERIFICATION ===")
    
    if not os.path.exists(kb_path):
        print(f"❌ Error: KB not found at {kb_path}")
        return

    with open(kb_path, "r", encoding="utf-8") as f:
        kb = json.load(f)
    
    interpreter = AutomotiveRuleInterpreter(kb)
    
    # Define test cases that EXACTLY match the protocols.json rules
    test_cases = [
        {
            "name": "LIN Sync Error Detection",
            "protocol": "LIN",
            "packet": {"pkt_id": 101, "sync_byte": "0xAA", "stream_id": "LIN_BUS_1"}, # Rule LIN_V001: pattern_match, expected 0x55, negate: True
            "expected_rule": "LIN_V001"
        },
        {
            "name": "IP TTL Zero (Loop) Detection",
            "protocol": "IP",
            "packet": {"pkt_id": 201, "ttl": 0, "stream_id": "IP_STREAM_1"}, # Rule IP_V001: threshold_comparison, ttl == 0
            "expected_rule": "IP_V001"
        },
        {
            "name": "IP DF Bit Violation",
            "protocol": "IP",
            "packet": {"pkt_id": 202, "flags_df": 1, "stream_id": "IP_STREAM_1"}, # Rule IP_V002: pattern_match, flags_df == 1
            "expected_rule": "IP_V002"
        },
        {
            "name": "ICMP Flood Threshold Detection",
            "protocol": "ICMP",
            "packet": {"pkt_id": 301, "stream_id": "ICMP_FLOOD_TEST"}, # Rule ICMP_V001: frequency_counter, threshold 10
            "expected_rule": "ICMP_V001",
            "repeat": 15
        },
        {
            "name": "ARP Request/Response Pair Validation",
            "protocol": "ARP",
            "packet": {"pkt_id": 401, "op": 1, "stream_id": "ARP_PAIR_1"}, # Rule ARP_V001: request_response
            "expected_rule": "ARP_V001"
        }
    ]

    for tc in test_cases:
        print(f"\n[Test] {tc['name']}")
        all_findings = []
        repeat = tc.get("repeat", 1)
        for i in range(repeat):
            findings = interpreter.evaluate(tc["protocol"], tc["packet"], timestamp=float(i))
            all_findings.extend(findings)
        
        hit = any(f["rule_id"] == tc["expected_rule"] for f in all_findings)
        if hit:
            finding = next(f for f in all_findings if f["rule_id"] == tc["expected_rule"])
            print(f"   ✅ SUCCESS: {tc['expected_rule']} triggered!")
            print(f"   Message: {finding['message']}")
        else:
            print(f"   ❌ FAILURE: {tc['expected_rule']} NOT triggered.")
            if all_findings:
                print(f"   Other rules triggered: {[f['rule_id'] for f in all_findings]}")
            else:
                print(f"   Registry check: Protocol {tc['protocol']} Rules: {[r['id'] for r in kb['rule_registry'].get(tc['protocol'], [])]}")

if __name__ == "__main__":
    run_perfect_test()
