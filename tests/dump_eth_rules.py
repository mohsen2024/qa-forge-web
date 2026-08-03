import json
from backend.tools.automotive_pcap.rule_interpreter import AutomotiveRuleInterpreter

kb_path = "backend/knowledge/protocols.json"
with open(kb_path, "r") as f:
    kb = json.load(f)

interpreter = AutomotiveRuleInterpreter(kb)
if "ETHERNET" in interpreter.active_rules:
    rules = interpreter.active_rules["ETHERNET"]
    print(f"Ethernet rules count: {len(rules)}")
    for r in rules:
        print(f"  Rule: {r.get('id')} - {r.get('logic')}")
else:
    print("CRITICAL: ETHERNET NOT FOUND")
