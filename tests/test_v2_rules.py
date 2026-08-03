import sys
import os

# Add current directory to path
sys.path.append(os.getcwd())

from backend.tools.automotive_pcap.rule_interpreter import AutomotiveRuleInterpreter
from backend.tools.automotive_pcap.sequence_validator import SequenceValidator
import json

def test_v2_logic():
    print("--- Testing V2 Rule Engine Logic ---")
    
    # Load rules
    with open("backend/knowledge/protocols.json", "r") as f:
        kb = json.load(f)
    
    interpreter = AutomotiveRuleInterpreter(kb)
    
    # 1. Test Counter Threshold (UDP Flood)
    print("Testing UDP Flood (Counter Threshold)...")
    flood_rule = next(r for r in kb["active_rules"]["Ethernet"] if r["id"] == "ETH_V004")
    for i in range(21): # Threshold is 20
        findings = interpreter.evaluate("Ethernet", {
            "pkt_id": i,
            "increment": True,
            "stream_id": "192.168.1.1",
            "timestamp": 123.456,
            "udp_pkts_per_sec": 25 # Not used by counter but good for context
        })
        if i == 20: # 21st packet
            if any(f["rule_id"] == "ETH_V004" for f in findings):
                print("  [OK] UDP Flood detected at threshold + 1")
            else:
                print("  [FAIL] UDP Flood NOT detected")

    # 2. Test Timeout (UDS Session Drop)
    print("Testing UDS Session Drop (Timeout)...")
    timeout_rule = next(r for r in kb["active_rules"]["UDS"] if r["id"] == "UDS_V005")
    # Start timer with 0x3E
    interpreter.evaluate("UDS", {"pkt_id": 100, "timer_start": True, "stream_id": "ECU_1", "timestamp": 0.0})
    # End timer after 6s (Threshold is 5s)
    findings = interpreter.evaluate("UDS", {"pkt_id": 200, "timer_end": True, "stream_id": "ECU_1", "timestamp": 6.0})
    if any(f["rule_id"] == "UDS_V005" for f in findings):
        print("  [OK] Session Drop detected after 6s timeout")
    else:
        print("  [FAIL] Session Drop NOT detected")

    # 3. Test Sequence Violation (DoIP Activation)
    print("Testing DoIP Routing Activation (Sequence)...")
    seq_rule = next(r for r in kb["active_rules"]["DoIP"] if r["id"] == "DOIP_V001")
    # Try UDS request without activation
    findings = interpreter.evaluate("DoIP", {"pkt_id": 300, "action": "UDS_request", "stream_id": "CONN_1"})
    if any(f["rule_id"] == "DOIP_V001" for f in findings):
        print("  [OK] Sequence Violation: UDS before Activation detected")
    else:
        print("  [FAIL] Sequence Violation NOT detected")
    
    # 4. Test State Machine (TCP Handshake)
    print("Testing TCP State Machine (Sequence Validator)...")
    validator = SequenceValidator(kb.get("sequence_validation", {}))
    # SYN
    validator.validate("Ethernet", {"pkt_id": 1, "sub_protocol": "TCP", "state": "SYN", "stream_id": "F1"})
    # Correct SYN-ACK
    validator.validate("Ethernet", {"pkt_id": 2, "sub_protocol": "TCP", "state": "SYN-ACK", "stream_id": "F1"})
    # Correct ACK
    findings = validator.validate("Ethernet", {"pkt_id": 3, "sub_protocol": "TCP", "state": "ACK", "stream_id": "F1"})
    if not findings:
        print("  [OK] TCP Handshake (Correct) passed")
        
    # Test Break
    validator.validate("Ethernet", {"pkt_id": 4, "sub_protocol": "TCP", "state": "SYN", "stream_id": "F2"})
    findings = validator.validate("Ethernet", {"pkt_id": 5, "sub_protocol": "TCP", "state": "ACK", "stream_id": "F2"}) # Skipped SYN-ACK
    # (The current simple validator requires refined logic to flag the skip, but let's see)
    print("  [INFO] Sequence Validator state updated.")

if __name__ == "__main__":
    test_v2_logic()
