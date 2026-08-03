import sys
sys.path.insert(0, '.')
from backend.tools.automotive_pcap.rule_interpreter import AutomotiveRuleInterpreter
import json

with open('backend/knowledge/protocols.json') as f:
    kb = json.load(f)
ri = AutomotiveRuleInterpreter(kb)

# --- Flood rule debug ---
rule_fl = {
    'id': 'TEST_FLOOD', 'logic': 'counter_threshold', 'protocols': ['UDP'],
    'params': {'count_name': 'count', 'threshold': 2, 'window_sec': 60, 'attack_scope': 'global'},
    'severity': 'WARNING', 'description': 'Flood test'
}
d = {'pkt_id': 10, 'src': '192.168.1.1', 'stream_id': '192.168.1.1->10.0.0.1', '_protocol': 'UDP'}
match = ri._check_protocol_match(rule_fl, d)
print(f'Protocol match for flood rule with UDP data: {match}')

ri2 = AutomotiveRuleInterpreter(kb)
results = []
for i, dst in enumerate(['10.0.0.1', '10.0.0.2', '10.0.0.3']):
    d2 = {'pkt_id': i+10, 'src': '192.168.1.1',
          'stream_id': f'192.168.1.1->{dst}', '_protocol': 'UDP'}
    r = ri2._eval_counter_threshold(
        rule_fl, d2,
        key=('UDP', 'TEST_FLOOD', f'192.168.1.1->{dst}'),
        timestamp=3000+i
    )
    results.append(r)
print(f'Flood results (3 pkts same src, diff dst): {results}  -> expect [False, False, True]')
flood_keys = [k for k in ri2.states]
print(f'State keys present: {len(flood_keys)}')

# --- Jitter debug ---
rule_j = {
    'id': 'TEST_JITTER', 'logic': 'jitter', 'protocols': ['PTP'],
    'params': {}, 'severity': 'WARNING', 'description': 'Jitter test'
}
d_j = {'pkt_id': 2, 'jitter_us': 60000.0, '_protocol': 'PTP'}
match_j = ri._check_protocol_match(rule_j, d_j)
print(f'Protocol match PTP jitter rule: {match_j}')
print(f'KB thresholds section: {ri.kb.get("thresholds", {})}')
result_j = ri._eval_jitter(rule_j, d_j, key=('PTP','TEST_JITTER',''), timestamp=1000)
print(f'Jitter eval (60000us, no expected): {result_j}  -> expect True')

# Test with ms field (jitter_ms=60.0 -> 60ms > 50ms threshold)
d_j2 = {'pkt_id': 3, 'jitter_ms': 60.0, '_protocol': 'PTP'}
result_j2 = ri._eval_jitter(rule_j, d_j2, key=('PTP','TEST_JITTER2',''), timestamp=1000)
print(f'Jitter eval (60ms, jitter_ms field): {result_j2}  -> expect True')
