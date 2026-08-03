"""
Fix specific handler issues for rules with in_meta=True but still failing.
Diagnose what the handler actually does with the data.
"""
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

# Focus on rules that are in_meta=True but still failing
focus = [
    'GLOBAL_V021', 'GLOBAL_V022', 'GLOBAL_V024', 'GLOBAL_V026', 'GLOBAL_V031',
    'GLOBAL_V032', 'GLOBAL_V033', 'GLOBAL_V044', 'GLOBAL_V051', 'GLOBAL_V053',
    'GLOBAL_V055', 'GLOBAL_V059', 'GLOBAL_V061',
    'UDS_V007', 'SECOC_SEQ_001', 'PTP_V006', 'IPSEC_V001', 'TP_SEQ_002',
    'TLS_V002', 'SECOC_V005', 'SOMEIP_V004',
    'UDS_V012', 'UDS_V013', 'UDS_V014', 'UDS_V015',
]

for rule_id in focus:
    if rule_id not in fail_ids:
        continue

    rule = None
    rule_cat = None
    for cat, rules in ri.items():
        for r in rules:
            if r.get('id') == rule_id:
                rule = r; rule_cat = cat; break
        if rule: break

    if not rule:
        print(f"{rule_id}: NOT_IN_INDEX")
        continue

    sc_data = scenarios.get(rule_id, {})
    meta = {'_protocol': sc_data.get('protocol', 'GLOBAL').upper(), 'pkt_id': 1}
    for s in sc_data.get('scenarios', []):
        if s.get('type') == 'FAIL':
            for k, v in s.items():
                if k not in ['type', 'description']:
                    meta[k] = v
                    meta[f'_{k}'] = v
            break

    logic_type = rule.get('logic', '')
    params = rule.get('params', {})
    handler = re.LOGIC_HANDLERS.get(logic_type)

    print(f"\n{rule_id} ({rule_cat}) logic={logic_type}")
    print(f"  params: {params}")
    print(f"  meta keys: {[k for k in meta if not k.startswith('_')]}")
    try:
        result = handler(rule, meta, ('SIM', rule_id, 'G'), 0) if handler else None
        print(f"  result: {result}")
    except Exception as e:
        print(f"  ERROR: {e}")
