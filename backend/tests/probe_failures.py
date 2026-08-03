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

def run(rid):
    rule = all_rules[rid]
    interp.states.clear()
    
    # P0
    pkt0 = generate_trigger_data(rule, 0)
    pkt0["pkt_id"] = 1; pkt0["timestamp"] = 1.0
    print(f"\n--- {rid} P0 ---")
    print("pkt0:", pkt0)
    interp.evaluate("GLOBAL", pkt0, timestamp=1.0)
    print("states:", interp.states)
    
    # P1
    pkt1 = generate_trigger_data(rule, 1)
    ts = 100.0
    pkt1["pkt_id"] = 2; pkt1["timestamp"] = ts
    print(f"\n--- {rid} P1 ---")
    print("pkt1:", pkt1)
    findings = interp.evaluate("GLOBAL", pkt1, timestamp=ts)
    
    # ** THE FIX: call check_timeouts! **
    timeouts = interp.check_timeouts(current_ts=ts, pkt_id=2, data=pkt1)
    findings.extend(timeouts)
    
    print("findings:", [f["rule_id"] for f in findings])
    print("states:", interp.states)

run("DOIP_V001")
run("UDS_V005")
run("UDS_SEQ_001")
