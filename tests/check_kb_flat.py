import json
from backend.tools.automotive_pcap.rule_interpreter import AutomotiveRuleInterpreter

kb_path = "backend/knowledge/protocols.json"
with open(kb_path, "r") as f:
    kb = json.load(f)

interpreter = AutomotiveRuleInterpreter(kb)
print(f"Active Rule Keys: {sorted(list(interpreter.active_rules.keys()))}")
if "ETHERNET" in interpreter.active_rules:
    rules = interpreter.active_rules["ETHERNET"]
    print(f"Ethernet rule IDs: {[r.get('id') for r in rules if isinstance(r, dict)]}")
else:
    print("CRITICAL: ETHERNET NOT FOUND IN ACTIVE RULES")
