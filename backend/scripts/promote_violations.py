import json
import os
import re

def promote_violations(legacy_path, current_path):
    print(f"--- PROMOTING VIOLATIONS FROM {legacy_path} ---")
    
    with open(legacy_path, "r", encoding="utf-8") as f:
        legacy = json.load(f)
    
    with open(current_path, "r", encoding="utf-8") as f:
        current = json.load(f)

    if "rule_registry" not in current:
        current["rule_registry"] = {}
    
    registry = current["rule_registry"]
    
    # 1. Add thresholds section if not present
    if "thresholds" not in current:
        current["thresholds"] = {
            "TCP": {
                "syn_flood_threshold": 100,
                "rst_storm_threshold": 50,
                "retransmission_threshold_percent": 15
            },
            "UDP": {
                "flood_threshold": 500
            },
            "PTP": {
                "sync_interval_ms": 125,
                "jitter_threshold_ms": 20
            }
        }

    # 2. Crawler to find 'violations' dictionaries
    def crawl_for_violations(data, proto_name=None):
        if isinstance(data, dict):
            # Capture protocol name if we hit an uppercase key or specific protocol key
            current_proto = proto_name
            for k, v in data.items():
                # Avoid capturing L1/L2 etc as proto names
                new_proto = k.upper() if (len(k) > 2 and k.isupper()) else current_proto
                
                if k == "violations" and isinstance(v, dict):
                    promote_dict_to_registry(v, new_proto or "GLOBAL")
                else:
                    crawl_for_violations(v, new_proto)
        elif isinstance(data, list):
            for item in data:
                crawl_for_violations(item, proto_name)

    def promote_dict_to_registry(violations_dict, proto):
        if proto not in registry:
            registry[proto] = []
        
        existing_ids = {r["id"] for r in registry[proto]}
        index = len(registry[proto]) + 1
        
        for k, description in violations_dict.items():
            rule_id = f"{proto}_V{index:03d}"
            # Check if this description already exists as a rule in this proto
            if any(description.lower() in r.get("description", "").lower() for r in registry[proto]):
                continue
                
            if rule_id in existing_ids:
                index += 1
                rule_id = f"{proto}_V{index:03d}"
            
            # Basic Logic Mapping
            logic = "field_validation"
            params = {}
            
            if "flood" in k.lower() or "storm" in k.lower() or "exhaustion" in k.lower():
                logic = "counter_threshold"
                params = {"threshold": "from_thresholds", "window_s": 1}
            elif "sequence" in k.lower() or "state" in k.lower():
                logic = "state_machine"
            
            new_rule = {
                "id": rule_id,
                "description": description,
                "logic": logic,
                "params": params,
                "severity": "WARNING" # As per user request
            }
            
            print(f"  [PROMOTING] {proto} -> {rule_id}: {description}")
            registry[proto].append(new_rule)
            existing_ids.add(rule_id)
            index += 1

    # 3. Specifically crawl iso_layers and protocols
    crawl_for_violations(legacy.get("iso_layers", {}))
    crawl_for_violations(legacy.get("protocols", {}))
    
    # 4. Save optimized KB
    with open(current_path, "w", encoding="utf-8") as f:
        json.dump(current, f, indent=2)
    
    print(f"\n--- SUCCESS: KB UPDATED AT {current_path} ---")

if __name__ == "__main__":
    promote_violations(
        "backend/knowledge/protocols_legacy.json",
        "backend/knowledge/protocols.json"
    )
