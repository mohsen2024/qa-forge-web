import json
import os
import sys

# Ensure we can import from backend
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from backend.tools.automotive_pcap.rule_interpreter import AutomotiveRuleInterpreter

def run_final_test():
    kb_path = "backend/knowledge/protocols.json"
    print(f"--- FINAL RULE ACTIVATION VERIFICATION ---")
    
    if not os.path.exists(kb_path):
        print(f"❌ Error: KB not found at {kb_path}")
        return

    with open(kb_path, "r", encoding="utf-8") as f:
        kb = json.load(f)
    
    interpreter = AutomotiveRuleInterpreter(kb)
    
    test_cases = [
        {
            "name": "LIN Sync Error",
            "protocol": "LIN",
            "packet": {"pkt_id": 1, "sync_byte": "0xAA", "stream_id": "LIN_1"}, # 0xAA != 0x55
            "expected_rule": "LIN_V001"
        },
        {
            "name": "ARP Request/Response Logic",
            "protocol": "ARP",
            "packet": {"pkt_id": 2, "op": 1, "stream_id": "ARP_1"}, # Request
            "expected_rule": "ARP_V001"
        },
        {
            "name": "IP TTL zero",
            "protocol": "IP",
            "packet": {"pkt_id": 3, "ttl": 0, "stream_id": "IP_1"},
            "expected_rule": "IP_V001"
        },
        {
            "name": "ICMP Flood (Multiple packets)",
            "protocol": "ICMP",
            "packet": {"pkt_id": 4, "stream_id": "ICMP_1"},
            "expected_rule": "ICMP_V001",
            "repeat": 15 # Threshold usually around 10
        }
    ]

    for tc in test_cases:
        print(f"\nTesting {tc['name']}...")
        all_findings = []
        repeat = tc.get("repeat", 1)
        for i in range(repeat):
            findings = interpreter.evaluate(tc["protocol"], tc["packet"], timestamp=float(i))
            all_findings.extend(findings)
        
        hit = any(f["rule_id"] == tc["expected_rule"] for f in all_findings)
        if hit:
            finding = next(f for f in all_findings if f["rule_id"] == tc["expected_rule"])
            print(f"✅ SUCCESS: {tc['expected_rule']} triggered!")
            print(f"   Message: {finding['message']}")
        else:
            print(f"❌ FAILURE: {tc['expected_rule']} NOT triggered.")
            if all_findings:
                print(f"   Other rules triggered: {[f['rule_id'] for f in all_findings]}")
            else:
                print(f"   No rules triggered at all.")

if __name__ == "__main__":
    run_final_test()
