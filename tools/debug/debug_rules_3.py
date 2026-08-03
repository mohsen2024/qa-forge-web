import os
import sys
import json
from backend.tools.automotive_pcap.rule_interpreter import AutomotiveRuleInterpreter

try:
    kb_path = os.path.join("backend", "knowledge", "protocols.json")
    with open(kb_path, "r", encoding="utf-8") as f:
        kb = json.load(f)

    print(f"KB Keys: {list(kb.keys())}")
    interpreter = AutomotiveRuleInterpreter(kb)
    print(f"Internal Rule Map Keys: {list(interpreter.rule_map.keys())}")
    for k, v in interpreter.rule_map.items():
        print(f"  {k}: {len(v)} rules")
except Exception as e:
    print(f"ERROR: {e}")
