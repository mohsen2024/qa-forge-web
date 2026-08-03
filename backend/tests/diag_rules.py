
import json
import sys
import os

# Add the project root to sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from backend.tools.automotive_pcap.rule_interpreter import AutomotiveRuleInterpreter

def diagnose():
    with open("backend/knowledge/protocols.json", "r", encoding="utf-8") as f:
        kb = json.load(f)
    
    interp = AutomotiveRuleInterpreter(kb)
    
    failing_ids = ["TLS_V001", "CAN_V004", "DOIP_SEQ_001", "ETH_V008"]
    
    print("--- CATEGORY INDEX CHECK ---")
    for rid in failing_ids:
        found = False
        for cat, rules in interp.rule_index.items():
            if any(r["id"] == rid for r in rules):
                print(f"Rule {rid} found in category: {cat}")
                found = True
        if not found:
            print(f"Rule {rid} NOT FOUND in any category index!")

    print("\n--- EVALUATION DEBUG (TLS_V001) ---")
    pkt = {"alert_level": "fatal", "pkt_id": 1}
    findings = interp.evaluate("TLS", pkt, timestamp=1.0)
    print(f"Findings: {findings}")
    if any(f.get("rule_id") == "TLS_V001" for f in findings):
        print("TLS_V001 TRIGGERED via evaluate()!")
    else:
        print("TLS_V001 FAILED to trigger via evaluate()!")

if __name__ == "__main__":
    diagnose()
