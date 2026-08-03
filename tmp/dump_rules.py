import json, sys
sys.path.insert(0, '.')
with open('backend/knowledge/protocols.json') as f:
    kb = json.load(f)

ri = kb.get('rule_registry', {})
for proto in ['GLOBAL', 'TCP', 'IP', 'ICMP', 'ARP', 'UDP']:
    rules = ri.get(proto, [])
    print(f"=== {proto} ({len(rules)}) ===")
    for r in rules:
        print(json.dumps(r, indent=2))
        print('---')
