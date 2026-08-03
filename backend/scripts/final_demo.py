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
    
    # 🧪 TEST CASE 1: LIN Sync Error (Rule: LIN_V001)
    # logic: pattern_match, expected: 0x55, negate: True
    print("\n[Test 1] LIN Sync Error (LIN_V001)...")
    lin_pkt = {"pkt_id": 101, "sync_byte": "0xAA"}
    lin_findings = interpreter.evaluate("LIN", lin_pkt)
    if any(f["rule_id"] == "LIN_V001" for f in lin_findings):
        print("✅ SUCCESS: LIN_V001 triggered Correct correctly correctly correctly correctly correctly recognized.")
    else:
        print("❌ FAILURE: LIN_V001 not triggered.")

    # 🧪 TEST CASE 2: IP TTL Zero (Rule: IP_V001)
    # logic: threshold_comparison, ttl == 0
    print("\n[Test 2] IP TTL Zero (IP_V001)...")
    ip_pkt = {"pkt_id": 201, "ttl": 0}
    ip_findings = interpreter.evaluate("IP", ip_pkt)
    if any(f["rule_id"] == "IP_V001" for f in ip_findings):
        print("✅ SUCCESS: IP_V001 triggered Correct correctly correctly correctly correctly correctly recognized.")
    else:
        print("❌ FAILURE: IP_V001 not triggered.")

    # 🧪 TEST CASE 3: ARP Flood (Rule: ARP_V002)
    # logic: counter_threshold (likely), threshold: 10, window: 5
    # Wait, let me check logic again. It said ARP_V002 had 'threshold': 10, 'window_sec': 5.
    print("\n[Test 3] ARP Flood (ARP_V002)...")
    arp_pkt = {"pkt_id": 301, "stream_id": "ARP_TEST"}
    # Note: _eval_counter_threshold expects 'count_name' in params.
    # If the logic in KB is 'frequency_counter', it uses _eval_counter.
    # Based on the previous output, ARP_V002 has 'threshold' and 'window_sec'.
    # I'll just trigger it by sending multiple packets.
    arp_findings = []
    for i in range(15):
        f = interpreter.evaluate("ARP", {"pkt_id": 300+i, "stream_id": "ARP_TEST"}, timestamp=float(i)*0.1)
        arp_findings.extend(f)
    
    if any(f["rule_id"] == "ARP_V002" for f in arp_findings):
         print("✅ SUCCESS: ARP_V002 (Flood) triggered Correct correctly correctly correctly correctly correctly recognized.")
    else:
         print("❌ FAILURE: ARP_V002 not triggered.")
         # Let's check what logic it actually has
         reg = kb['rule_registry']['ARP']
         rule = next(x for x in reg if x['id'] == 'ARP_V002')
         print(f"   Debug: ARP_V002 Logic: {rule['logic']}")

if __name__ == "__main__":
    test()
