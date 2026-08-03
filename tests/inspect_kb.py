import sys, json
sys.path.insert(0, '.')

with open('backend/knowledge/protocols.json', 'r', encoding='utf-8') as f:
    kb = json.load(f)

active = kb.get('active_rules') or kb.get('sequence_validation', {})

# Show first rule for each protocol so we can see the structure
data = {}
for proto, cfg in active.items():
    if isinstance(cfg, list) and cfg:
        rule = cfg[0]
        data[proto] = {
            'rule_id': rule.get('id'),
            'logic': rule.get('logic'),
            'field': rule.get('params', {}).get('field') or rule.get('field'),
            'severity': rule.get('severity'),
        }
        
with open('kb_rules.json', 'w') as f:
    json.dump(data, f, indent=2)
print("Done")

# Also check what the pcap_reader dispatches as protocol names
print("\nProtocol dispatch in pcap_reader.py:")
print("  CAN -> audit_can_timing -> 'CAN'")
print("  PTP -> audit_ptp -> 'PTP'")  
print("  SOME/IP -> audit_someip_sd -> 'SOMEIP'")
print("  DoIP -> audit_doip -> 'DoIP'")
print("  SecOC -> audit_security -> 'SecOC'")
print("\nKB active_rules keys:", list(active.keys()))
