
import json
import os
from backend.tools.automotive_pcap.rule_interpreter import AutomotiveRuleInterpreter

kb_path = os.path.join("backend", "knowledge", "protocols.json")
with open(kb_path, "r", encoding="utf-8") as f:
    kb = json.load(f)

print(f"KB Keys: {list(kb.keys())}")
interpreter = AutomotiveRuleInterpreter(kb)
print(f"Internal Rule Map Keys: {list(interpreter.rule_map.keys())}")

