"""
Full audit: find ALL failing rules (not just top 20) and their exact params.
"""
import json, os, sys
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
from backend.tools.automotive_pcap.rule_interpreter import AutomotiveRuleInterpreter
from backend.tests.rule_audit_tool import generate_trigger_data

kb_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "knowledge", "protocols.json"))
with open(kb_path, 'r') as f:
    kb = json.load(f)

interp = AutomotiveRuleInterpreter(kb)

registry = kb.get("rule_registry", {})
all_rules_map = {}
for rules in registry.values():
    for r in rules:
        if r.get("id"): all_rules_map[r["id"]] = r

all_rule_ids = sorted(all_rules_map.keys())
failed = []

for rid in all_rule_ids:
    rule = all_rules_map[rid]
    logic = rule.get("logic","")
    interp.states.clear()

    triggered = False
    for i in range(15):
        ts = 1.0 + (i * 100.0 if "timeout" in logic or "violation" in logic else i * 0.5)
        pkt = generate_trigger_data(rule, i)
        pkt["pkt_id"] = i + 1
        pkt["timestamp"] = ts
        if i == 0:
            interp.evaluate("GLOBAL", pkt, timestamp=ts)
            continue
        findings = interp.evaluate("GLOBAL", pkt, timestamp=ts)
        if any(str(f.get("rule_id")) == rid for f in findings):
            triggered = True
            break

    if not triggered:
        failed.append((rid, logic, rule.get("params", {}), {k:v for k,v in rule.items() if k not in ['id','logic','params','description','message','severity','root_cause','protocols','mitigation','details']}))

print(f"\nFAILED: {len(failed)} / {len(all_rule_ids)}\n")
for rid, logic, params, extras in failed:
    print(f"  {rid:35s}  logic={logic:30s}  params={list(params.keys())}  extras={list(extras.keys())}")
