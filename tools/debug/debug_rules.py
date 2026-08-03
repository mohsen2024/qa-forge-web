
import json
import os
from backend.tools.automotive_pcap.rule_interpreter import AutomotiveRuleInterpreter

kb_path = os.path.join("backend", "knowledge", "protocols.json")
with open(kb_path, "r", encoding="utf-8") as f:
    kb = json.load(f)

interpreter = AutomotiveRuleInterpreter(kb)
print(f"Active Rule Keys: {list(interpreter.rule_map.keys())}")
for proto, rules in interpreter.rule_map.items():
    print(f"{proto}: {[r.get(\"id\") for r in rules]}")

