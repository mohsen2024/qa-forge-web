import json
import os
import sys

# Add backend to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from backend.tools.automotive_pcap.rule_interpreter import AutomotiveRuleInterpreter

def test():
    with open("backend/knowledge/protocols.json", "r") as f:
        kb = json.load(f)
    
    interpreter = AutomotiveRuleInterpreter(kb)
    
    tests = [
        ("LIN", {"pkt_id": 1, "sync_byte": "0xAA"}),
        ("IP", {"pkt_id": 2, "ttl": 0}),
        ("ARP", {"pkt_id": 3, "ip_address": "192.168.1.1", "mac_address": "AA:BB:CC"}),
        ("ARP", {"pkt_id": 4, "ip_address": "192.168.1.1", "mac_address": "DD:EE:FF"})
    ]
    
    print("--- Final Rule Check ---")
    for proto, pkt in tests:
        findings = interpreter.evaluate(proto, pkt)
        ids = [f["rule_id"] for f in findings]
        print(f"Protocol {proto}: {ids}")
        if not ids:
            print(f"  FAILED: No rules triggered for {proto}")
        else:
            print(f"  SUCCESS: {proto} rules active.")

if __name__ == "__main__":
    test()
