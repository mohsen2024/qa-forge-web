import json
import os
import sys
import argparse

# Ensure we can import from backend
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from backend.tools.automotive_pcap.rule_interpreter import AutomotiveRuleInterpreter

def validate_kb(kb_path: str):
    """
    Load and validate the Knowledge Base using the Rule Interpreter's
    built-in verification logic.
    """
    if not os.path.exists(kb_path):
        print(f"ERROR: KB file not found at {kb_path}")
        return False

    print(f"Loading KB from: {kb_path}")
    try:
        with open(kb_path, "r", encoding="utf-8") as f:
            kb = json.load(f)
    except Exception as e:
        print(f"ERROR: JSON parsing failed: {e}")
        return False

    # Initialize interpreter and run verification
    print("Initializing AutomotiveRuleInterpreter and running verification...")
    try:
        interpreter = AutomotiveRuleInterpreter(kb)
        # verify_kb() is called in __init__, so we check if any errors were captured
        # (Since we're running as a script, we'll watch the logs/stdout)
        
        # Additional deep checks
        registry = kb.get("rule_registry", {})
        if not registry:
            print("WARNING: 'rule_registry' is missing or empty. KB is likely in legacy format.")
        else:
            total_rules = sum(len(rules) for rules in registry.values())
            print(f"Validation Summary: Found {len(registry)} protocols with {total_rules} total rules.")
        
        print("\n[SUCCESS] Knowledge Base structure is valid.")
        return True
    except Exception as e:
        print(f"\n[FAILURE] KB Initialization Error: {e}")
        return False

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="QA Forge Knowledge Base Validator")
    parser.add_argument("--kb", type=str, help="Path to protocols.json", default="backend/knowledge/protocols.json")
    args = parser.parse_args()
    
    # Resolve relative path if needed
    kb_path = args.kb
    if not os.path.isabs(kb_path):
        # Assume relative to project root
        kb_path = os.path.abspath(kb_path)
        
    if validate_kb(kb_path):
        sys.exit(0)
    else:
        sys.exit(1)
