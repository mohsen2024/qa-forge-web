"""Quick audit showing remaining failures with key params."""
import json, os, sys
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
from backend.tools.automotive_pcap.rule_interpreter import AutomotiveRuleInterpreter
from backend.tests.rule_audit_tool import generate_trigger_data

kb_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "knowledge", "protocols.json"))
with open(kb_path) as f:
    kb = json.load(f)

interp = AutomotiveRuleInterpreter(kb)
all_rules = {}
for rules in kb.get("rule_registry", {}).values():
    for r in rules:
        if r.get("id"): all_rules[r["id"]] = r

failed = []
for rid, rule in sorted(all_rules.items()):
    logic = rule.get("logic", "")
    interp.states.clear()
    triggered = False
    pkt0 = generate_trigger_data(rule, 0)
    pkt0["pkt_id"] = 1; pkt0["timestamp"] = 1.0
    interp.evaluate("GLOBAL", pkt0, timestamp=1.0)
    for i in range(1, 15):
        ts = 1.0 + i * 100.0
        pkt = generate_trigger_data(rule, i)
        pkt["pkt_id"] = i+1; pkt["timestamp"] = ts
        findings = interp.evaluate("GLOBAL", pkt, timestamp=ts)
        if any(str(f.get("rule_id")) == rid for f in findings):
            triggered = True; break
    if not triggered:
        params = rule.get("params", {})
        extras = {k: v for k, v in rule.items() if k not in ("id","logic","params","description","message","severity","root_cause","protocols","mitigation","details")}
        failed.append((rid, logic, params, extras))

print(f"FAILED: {len(failed)}/198")
for rid, logic, params, extras in failed:
    print(f"\n  {rid}  [{logic}]")
    print(f"    params: {json.dumps(params, default=str)}")
    if extras: print(f"    extras: {json.dumps(extras, default=str)}")
