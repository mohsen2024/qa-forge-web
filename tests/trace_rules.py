"""Deep-trace specific failing rules to find exact handler issue."""
import sys, os
sys.path.insert(0, os.path.abspath('.'))

import json
from backend.tools.automotive_pcap.expert_logic import ExpertLogic

logic = ExpertLogic()
ri = logic.rule_engine.rule_index
re = logic.rule_engine
scenarios = json.load(open('tests/test_scenarios.json'))

def trace_rule(rule_id, expected_type='FAIL'):
    """Find the rule and simulate evaluation."""
    # Find rule in index
    rule = None
    for cat, rules in ri.items():
        for r in rules:
            if r.get('id') == rule_id:
                rule = r
                rule_cat = cat
                break

    if not rule:
        print(f"{rule_id}: NOT FOUND IN RULE INDEX")
        return

    # Build data from scenario
    sc_data = scenarios.get(rule_id, {})
    proto = sc_data.get('protocol', 'GLOBAL').upper()
    if proto == 'CAN-FD': proto = 'CAN_FD'

    meta = {'_protocol': proto, 'pkt_id': 1}
    for s in sc_data.get('scenarios', []):
        if s.get('type') == expected_type:
            for k, v in s.items():
                if k not in ['type', 'description']:
                    meta[f'_{k}'] = v
                    meta[k] = v  # also without prefix
            break

    logic_type = rule.get('logic', '?')
    handler = re.LOGIC_HANDLERS.get(logic_type)

    print(f"\n{rule_id} ({rule_cat})")
    print(f"  logic: {logic_type}, handler: {handler.__name__ if handler else 'NONE'}")
    print(f"  rule params: {rule.get('params', {})}")
    print(f"  test meta: {meta}")

    if handler:
        result = handler(rule, meta, key=('SIM', rule_id, 'GLOBAL'))
        print(f"  => handler returns: {result}")

        if not result and expected_type == 'FAIL':
            print(f"  *** WOULD FAIL TEST (expected to trigger)")
    else:
        print(f"  *** NO HANDLER for logic={logic_type}")

# Trace the key failing rules
for rid in [
    'ETH_V001', 'ETH_V003', 'ETH_V004', 'ETH_V005', 'ETH_V006',
    'SECOC_V002', 'SECOC_V003',
    'MACSEC_V001', 'MACSEC_V002',
    'DOIP_V002', 'DOIP_V003',
    'ARP_V001', 'ARP_V002',
    'TLS_V001', 'IPSEC_V001', 'IKE_V001',
    'CAN_V002', 'CANFD_V001',
    'ISO_TP', 'TP_V001',
    'TSN_V001', 'GLOBAL_V023',
]:
    if rid in ri or any(r.get('id') == rid for rules in ri.values() for r in rules):
        trace_rule(rid)
    elif rid in scenarios:
        trace_rule(rid)
