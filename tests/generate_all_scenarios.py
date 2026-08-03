import json
import os

PROTOCOLS_FILE = "backend/knowledge/protocols.json"
SCENARIOS_FILE = "tests/test_scenarios.json"

def generate():
    if not os.path.exists(PROTOCOLS_FILE):
        print(f"Error: {PROTOCOLS_FILE} not found")
        return

    with open(PROTOCOLS_FILE, "r") as f:
        kb = json.load(f)

    registry = kb.get("rule_registry", {})
    
    # Load existing scenarios to avoid duplicates or to merge
    if os.path.exists(SCENARIOS_FILE):
        with open(SCENARIOS_FILE, "r") as f:
            scenarios = json.load(f)
    else:
        scenarios = {}

    total_added = 0
    for proto, rules in registry.items():
        # Iterate through EVERYTHING in protocols.json
        for rule in rules:
            rule_id = rule.get("id")
            if not rule_id: continue
            
            # Skip if already exists and has scenarios
            if rule_id in scenarios and scenarios[rule_id].get("scenarios"):
                continue
                
            logic = rule.get("logic")
            desc = rule.get("description", "No description")
            
            new_entry = {
                "protocol": proto,
                "description": desc,
                "scenarios": []
            }
            
            # Heuristic generation based on logic type
            if logic == "field_match":
                field = rule.get("field") or rule.get("params", {}).get("field")
                expected = rule.get("value") or rule.get("params", {}).get("expected") or rule.get("params", {}).get("value")
                
                if field and expected:
                    new_entry["scenarios"] = [
                        {
                            "type": "PASS",
                            "description": f"Field {field} matches {expected}",
                            field: expected
                        },
                        {
                            "type": "FAIL",
                            "description": f"Field {field} mismatch",
                            field: "0xFF" if str(expected).startswith("0x") else 999
                        }
                    ]
            
            elif logic == "field_missing":
                field = rule.get("field")
                if field:
                    new_entry["scenarios"] = [
                        {
                            "type": "PASS",
                            "description": f"Field {field} is present",
                            field: "some_value"
                        },
                        {
                            "type": "FAIL",
                            "description": f"Field {field} is missing",
                            "has_mac": False if field == "mac" else True # Special case for SecOC generator
                        }
                    ]
            
            elif logic == "threshold_comparison":
                params = rule.get("params", {})
                field = params.get("field") or rule.get("input")
                op = params.get("operator") or rule.get("operator")
                limit = params.get("limit") or rule.get("value")
                
                if field and op and limit is not None:
                    try:
                        limit_val = float(limit)
                        pass_val = limit_val - 1 if op == ">" else limit_val + 1
                        fail_val = limit_val + 1 if op == ">" else limit_val - 1
                        
                        new_entry["scenarios"] = [
                            {
                                "type": "PASS",
                                "description": f"{field} {op} {limit} is false",
                                field: pass_val
                            },
                            {
                                "type": "FAIL",
                                "description": f"{field} {op} {limit} is true",
                                field: fail_val
                            }
                        ]
                    except: pass
            
            elif logic in ["cyclic_window", "cyclic_violation"]:
                interval = rule.get("params", {}).get("expected_interval_ms") or 100
                new_entry["scenarios"] = [
                    {
                        "type": "PASS",
                        "description": f"Cyclic window {interval}ms",
                        "intervals_ms": [interval, interval, interval]
                    },
                    {
                        "type": "FAIL",
                        "description": f"Cyclic window violation ({interval*2}ms)",
                        "intervals_ms": [interval, interval*2, interval]
                    }
                ]
            
            elif logic in ["sequence_number", "sequence_gap", "sequence_validation"]:
                new_entry["scenarios"] = [
                    {
                        "type": "PASS",
                        "description": "Consecutive sequence IDs",
                        "sequence_ids": [1, 2, 3]
                    },
                    {
                        "type": "FAIL",
                        "description": "Gap in sequence IDs",
                        "sequence_ids": [1, 5, 6]
                    }
                ]
            
            elif logic == "enum_validation":
                field = rule.get("field")
                valid = rule.get("valid_values", [])
                if field and valid:
                    new_entry["scenarios"] = [
                        {
                            "type": "PASS",
                            "description": f"Valid enum {valid[0]}",
                            field: valid[0]
                        },
                        {
                            "type": "FAIL",
                            "description": f"Invalid enum 0xFF",
                            field: "0xFF"
                        }
                    ]
            
            elif logic in ["timing_violation", "timing_jitter", "jitter"]:
                new_entry["scenarios"] = [
                    { "type": "PASS", "description": "Timing within limits", "intervals_ms": [10, 10, 10] },
                    { "type": "FAIL", "description": "Timing violation", "intervals_ms": [10, 50, 10] }
                ]
            
            elif logic in ["size_validation", "length_mismatch", "field_validation"]:
                field = rule.get("field") or "payload_len"
                new_entry["scenarios"] = [
                    { "type": "PASS", "description": "Valid size", field: 8 },
                    { "type": "FAIL", "description": "Invalid size", field: 99 }
                ]
                
            elif "state_machine" in logic or "sequence" in logic:
                new_entry["scenarios"] = [
                    { "type": "PASS", "description": "Valid state sequence", "sequence": ["STATE_A", "STATE_B"] },
                    { "type": "FAIL", "description": "Invalid state sequence", "sequence": ["STATE_B"] }
                ]
                
            elif "heartbeat" in logic:
                new_entry["scenarios"] = [
                    { "type": "PASS", "description": "Heartbeat present", "intervals_ms": [100, 100] },
                    { "type": "FAIL", "description": "Heartbeat missing", "intervals_ms": [100, 5000] }
                ]

            # Final fallback to a generic field check for anything else
            if not new_entry["scenarios"]:
                field = rule.get("field") or "status"
                new_entry["scenarios"] = [
                    { "type": "PASS", "description": "Generic pass", field: 0 },
                    { "type": "FAIL", "description": "Generic fail", field: 1 }
                ]

            if new_entry["scenarios"]:
                scenarios[rule_id] = new_entry
                total_added += 1
                print(f"Added draft scenarios for {rule_id} ({logic})")

    with open(SCENARIOS_FILE, "w") as f:
        json.dump(scenarios, f, indent=4)
    
    print(f"Total rules drafted: {total_added}")

if __name__ == "__main__":
    generate()
