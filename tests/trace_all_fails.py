"""Deep trace all failing rules and generate the needed scenario fixes."""
import sys, os
sys.path.insert(0, os.path.abspath('.'))

import json
from backend.tools.automotive_pcap.expert_logic import ExpertLogic

logic = ExpertLogic()
ri = logic.rule_engine.rule_index
re = logic.rule_engine
scenarios = json.load(open('tests/test_scenarios.json'))

report = json.load(open('tests/coverage_report.json'))
fail_ids = set(d['rule_id'] for d in report['details'] if d['status']=='FAIL' and d['expected_type']=='FAIL')

for rule_id in sorted(fail_ids):
    # Find rule in index
    rule = None
    rule_cat = None
    for cat, rules in ri.items():
        for r in rules:
            if r.get('id') == rule_id:
                rule = r
                rule_cat = cat
                break
        if rule:
            break

    if not rule:
        print(f"{rule_id}: NOT_IN_INDEX")
        continue

    sc_data = scenarios.get(rule_id, {})
    proto = sc_data.get('protocol', 'GLOBAL').upper()
    if proto == 'CAN-FD': proto = 'CAN_FD'

    # Build FAIL scenario meta
    meta = {'_protocol': proto, 'pkt_id': 1}
    fail_sc = None
    for s in sc_data.get('scenarios', []):
        if s.get('type') == 'FAIL':
            fail_sc = s
            for k, v in s.items():
                if k not in ['type', 'description']:
                    meta[f'_{k}'] = v
                    meta[k] = v
            break

    logic_type = rule.get('logic', '?')
    params = rule.get('params', {})
    handler = re.LOGIC_HANDLERS.get(logic_type)

    key = ('SIM', rule_id, 'GLOBAL')

    result = None
    err = None
    try:
        result = handler(rule, meta, key=key) if handler else None
    except Exception as e:
        err = str(e)

    if result:
        continue  # Already working

    # Print diagnosis
    target_field = params.get('field') or params.get('count_name') or rule.get('field')
    present = target_field in meta or (target_field and f'_{target_field}' in meta) if target_field else 'N/A'

    print(f"{rule_id}|{rule_cat}|{logic_type}|field={target_field}|in_meta={present}|sc={list((fail_sc or {}).keys())}|err={err}")
