import json
from collections import defaultdict

r = json.load(open('tests/coverage_report.json'))
s = json.load(open('tests/test_scenarios.json'))

fails = [d for d in r['details'] if d['status'] == 'FAIL']
pf = [d for d in fails if d['expected_type'] == 'PASS']
ff = [d for d in fails if d['expected_type'] == 'FAIL']

print('=== FALSE POSITIVES (PASS wrongly fires) ===')
for d in pf:
    rule_id = d['rule_id']
    proto = s.get(rule_id, {}).get('protocol', '?')
    print('  {} [proto={}] triggered={}'.format(rule_id, proto, d['triggered_rules']))

print()
print('=== FALSE NEGATIVES by protocol ({} total) ==='.format(len(ff)))
by_proto = defaultdict(list)
for d in ff:
    rule_id = d['rule_id']
    proto = s.get(rule_id, {}).get('protocol', '?')
    by_proto[proto].append(rule_id)

for proto, rules in sorted(by_proto.items(), key=lambda x: -len(x[1])):
    print('  [{}] ({}): {}'.format(proto, len(rules), ', '.join(rules[:8])))
