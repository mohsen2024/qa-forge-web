"""
Deep diagnostic: Inspect every failing rule's exact params so we can fix the evaluators.
"""
import json, os, sys
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
from backend.tools.automotive_pcap.rule_interpreter import AutomotiveRuleInterpreter

FAILING_SAMPLE = [
    "CANFD_V003", "CANFD_V004", "CAN_SEQ_003", "CAN_V001", "CAN_V003",
    "DOIP_SEQ_001", "DOIP_SEQ_002", "DOIP_SEQ_003", "DOIP_V001", "DOIP_V007",
    "ETH_ARP_SEQ_001", "ETH_PTP_SEQ_002", "ETH_PTP_SEQ_003", "ETH_PTP_SEQ_005",
    "ETH_PTP_SEQ_007", "ETH_SOMEIP_SEQ_002", "ETH_SOMEIP_SEQ_003",
    "ETH_TCP_SEQ_002", "ETH_UDP_SEQ_001", "ETH_V006", "ETH_V008", "ETH_V009",
    "CAN_SEQ_001", "CAN_SEQ_002",
]

kb_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "knowledge", "protocols.json"))
with open(kb_path, 'r') as f:
    kb = json.load(f)

# Flatten all rules
all_rules = {}
def crawl(obj):
    if isinstance(obj, dict):
        if "id" in obj and "logic" in obj:
            all_rules[obj["id"]] = obj
        for v in obj.values():
            crawl(v)
    elif isinstance(obj, list):
        for item in obj:
            crawl(item)
crawl(kb)

print(f"Total rules found in KB: {len(all_rules)}\n")

for rid in sorted(FAILING_SAMPLE):
    rule = all_rules.get(rid)
    if not rule:
        print(f"[NOT FOUND IN KB] {rid}")
        continue
    print(f"\n{'='*60}")
    print(f"ID: {rid}  LOGIC: {rule.get('logic')}")
    print(f"PARAMS: {json.dumps(rule.get('params', {}), indent=2)}")
    # Show top-level field aliases too
    top_level = {k: v for k, v in rule.items() if k not in ['id','logic','params','description','message','severity','root_cause','protocols','mitigation','details']}
    if top_level:
        print(f"ROOT-LEVEL EXTRAS: {top_level}")
