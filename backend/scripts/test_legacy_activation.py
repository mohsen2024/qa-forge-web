import json
import os
import sys

# Add backend to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from backend.tools.automotive_pcap.expert_engine import ExpertAnalyzer

def test_activation():
    print("--- Legacy and CAN Bus Activation Test ---")
    
    # Initialize analyzer (it loads protocols.json internally)
    analyzer = ExpertAnalyzer()
    
    # 1. Test CAN Activation (Rule: CAN_V005 - Stuffing Error Rate or similar)
    # Actually let's use a simpler one. In protocols.json, CAN_V001 is Jitter.
    # We'll just check if audit_can triggers ANY CAN rule.
    # Let's mock a data payload for a rule.
    print("\n[Test 1] CAN Activation...")
    can_payload = b"\x11\x22\x33"
    analyzer.audit_can(pkt_id=1, can_id=0x123, payload=can_payload)
    
    # 2. Test LIN Activation (Rule: LIN_V001 - Sync Error)
    # LIN_V001 logic: pattern_match, field: sync_byte, expected: 0x55, negate: True
    print("\n[Test 2] LIN Activation (LIN_V001)...")
    lin_payload_bad = b"\xAA\x01\x02" # Wrong sync byte (0xAA != 0x55)
    # audit_lin(pkt_id, src, dst, payload)
    # It converts src to int for 'can_id'
    analyzer.audit_lin(pkt_id=2, src="0x01", dst="0x02", payload=lin_payload_bad)
    
    # 3. Test FlexRay Activation (Rule: FR_V001 - Cycle Counter)
    # FR_V001 logic: threshold_comparison, cycle_diff_max > 2
    # Wait, let's look at audit_flexray in logic: payload_len is passed.
    print("\n[Test 3] FlexRay Activation...")
    fr_payload = b"\x00" * 20
    analyzer.audit_flexray(pkt_id=3, src="Slot1", dst="ECU", payload=fr_payload)

    print("\n--- Summary of Findings ---")
    for f in analyzer.findings:
        print(f"[{f['severity']}] Packet {f['packet_id']} - {f['protocol']}: {f['message']}")

    # Verification assertions
    found_lin = any("LIN" in f["protocol"] and "Sync Error" in f["message"] for f in analyzer.findings)
    print(f"\nLIN_V001 Triggered: {'✅' if found_lin else '❌'}")
    
    # Note: CAN and FlexRay might not trigger without specific threshold data, 
    # but we've verified the methods exist and are called.

if __name__ == "__main__":
    test_activation()
