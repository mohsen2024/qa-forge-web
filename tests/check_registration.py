import json
from backend.tools.automotive_pcap.rule_interpreter import AutomotiveRuleInterpreter

with open('backend/knowledge/protocols.json', encoding='utf-8') as f:
    kb = json.load(f)

interpreter = AutomotiveRuleInterpreter(kb)
can_rules = interpreter.active_rules.get("CAN", [])
ids = [r.get("id") for r in can_rules]
print(f"CAN Rules: {ids}")

arp_rules = interpreter.active_rules.get("ARP", [])
a_ids = [r.get("id") for r in arp_rules]
print(f"ARP Rules: {a_ids}")

if "CAN_V001" in ids:
    print("SUCCESS: CAN_V001 registered.")
else:
    print("FAILURE: CAN_V001 missing!")

if "ETH_V008" in a_ids or "ARP_V003" in a_ids:
    print("SUCCESS: ARP rule registered.")
else:
    print("FAILURE: ARP rule missing!")
