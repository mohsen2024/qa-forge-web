import os
import sys
from unittest.mock import MagicMock

# Mock out any backend imports that might fail
sys.modules['backend.tools.automotive_pcap.can_fd_analyzer'] = MagicMock()

from backend.tools.automotive_pcap.expert_logic import ExpertLogic

def test_kb_load():
    print("Testing ExpertLogic with Optimized KB...")
    try:
        logic = ExpertLogic()
        print(f"KB Path: {logic.kb_path}")
        print(f"Rule Registry Protocols: {list(logic.rule_engine.rule_index.keys())}")
        
        # Verify a specific rule exists
        uds_rules = logic.rule_engine.rule_index.get("UDS", [])
        if uds_rules:
            print(f"Successfully loaded {len(uds_rules)} UDS rules.")
            print(f"Sample Rule ID: {uds_rules[0].get('id')}")
        else:
            print("ERROR: No UDS rules found!")
            sys.exit(1)
            
        print("KB Verification SUCCESS.")
    except Exception as e:
        print(f"KB Verification FAILED: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)

if __name__ == "__main__":
    test_kb_load()
