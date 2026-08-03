import json
import os

kb_path = "backend/knowledge/protocols.json"
if not os.path.exists(kb_path):
    print(f"Error: {kb_path} missing")
    exit(1)

with open(kb_path, 'r') as f:
    kb = json.load(f)

field_map = {}

def traverse(d):
    if isinstance(d, dict):
        rule_id = d.get('id')
        params = d.get('params')
        if rule_id and isinstance(params, dict):
            field_map[rule_id] = params.get('field')
        
        for k, v in d.items():
            traverse(v)
    elif isinstance(d, list):
        for item in d:
            traverse(item)

traverse(kb)
print(json.dumps(field_map, indent=2))
