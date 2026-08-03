import json
import os

def upgrade_kb(input_path, output_path):
    with open(input_path, 'r', encoding='utf-8') as f:
        kb = json.load(f)

    rule_registry = {}

    def extract_rules(data, parent_proto=None):
        if not isinstance(data, dict):
            return
        
        for k, v in data.items():
            current_proto = k if k.isupper() else parent_proto
            
            # Rule detection
            if isinstance(v, list) and len(v) > 0 and 'id' in v[0]:
                proto_key = current_proto or "GLOBAL"
                if proto_key not in rule_registry:
                    rule_registry[proto_key] = []
                for rule in v:
                    if rule.get('id') not in [r.get('id') for r in rule_registry[proto_key]]:
                        rule_registry[proto_key].append(rule)
            elif isinstance(v, dict):
                if 'rules' in v and isinstance(v['rules'], list):
                    proto_key = k.upper() if k.isupper() else current_proto or "GLOBAL"
                    if proto_key not in rule_registry:
                        rule_registry[proto_key] = []
                    for rule in v['rules']:
                        if rule.get('id') not in [r.get('id') for r in rule_registry[proto_key]]:
                            rule_registry[proto_key].append(rule)
                
                extract_rules(v, current_proto)

    # Scrape all rules
    extract_rules(kb.get('iso_layers', {}))
    extract_rules(kb.get('protocols', {}))
    extract_rules(kb.get('sequence_validation', {}))
    
    # Also grab active_rules if they exist as a separate top-level
    active_rules = kb.get('active_rules', {})
    for k, v in active_rules.items():
        if k.upper() not in rule_registry:
            rule_registry[k.upper()] = []
        rule_registry[k.upper()].extend(v)

    # Standardize Rule Registry: Sort by ID for stability
    for proto in rule_registry:
        rule_registry[proto] = sorted(rule_registry[proto], key=lambda x: x.get('id', ''))

    # Build the New KB
    # We keep iso_layers and protocols BUT only the documentation parts (if they don't have 'rules')
    # This is a bit tricky to do automatically without losing data.
    # Alternative: Just add the rule_registry and keep the rest as "Specs".
    
    new_kb = {
        "metadata": {
            "version": "3.0",
            "description": "Optimized Automotive Knowledge Base"
        },
        "rule_registry": rule_registry,
        "port_mappings": kb.get("port_mappings", {}),
        "asil_mapping": kb.get("asil_mapping", {}),
        "thresholds": kb.get("thresholds", {}),
        "attack_patterns": kb.get("attack_patterns", {}),
        "compliance_standards": kb.get("compliance_standards", {}),
        # Preserve documentation sections but we'll try to strip rules from them in a second pass
    }

    # Second pass: remove rules from nested structures to keep it clean
    def strip_rules(data):
        if not isinstance(data, dict): return
        keys_to_clear = []
        for k, v in data.items():
            if k == 'rules' and isinstance(v, list):
                keys_to_clear.append(k)
            elif isinstance(v, list) and len(v) > 0 and isinstance(v[0], dict) and 'id' in v[0]:
                keys_to_clear.append(k)
            else:
                strip_rules(v)
        for k in keys_to_clear:
            del data[k]

    doc_iso = json.loads(json.dumps(kb.get('iso_layers', {})))
    doc_proto = json.loads(json.dumps(kb.get('protocols', {})))
    strip_rules(doc_iso)
    strip_rules(doc_proto)
    
    new_kb["iso_specs"] = doc_iso
    new_kb["protocol_specs"] = doc_proto

    with open(output_path, 'w', encoding='utf-8') as f:
        json.dump(new_kb, f, indent=2)

    print(f"Successfully upgraded KB to {output_path}")
    print(f"Total Protocols Indexed: {len(rule_registry)}")

if __name__ == "__main__":
    upgrade_kb(
        "c:/Users/heroo/Desktop/New project/qa-forge-web/backend/knowledge/protocols_legacy.json",
        "c:/Users/heroo/Desktop/New project/qa-forge-web/backend/knowledge/protocols_optimized_v2.json"
    )
