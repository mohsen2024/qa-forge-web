import os
import sys
from backend.tools.automotive_pcap.pcap_reader import PcapAnalyzer

pcap_path = "tests/master_diagnostic_v4_4k.pcap"
result = PcapAnalyzer.analyze_pcap(pcap_path, max_packets=4000)
findings = result.get("findings", [])

# Look for 0x100 jitter
jitter_pkt = None
for f in findings:
    if f.get("rule_id") == "CAN_V001":
        jitter_pkt = f.get("packet_id")
        print(f"SUCCESS: CAN_V001 found at pkt {jitter_pkt}")

if not jitter_pkt:
    print("FAILURE: CAN_V001 NOT FOUND!")
    # Check all CAN findings for IDs that might be jitter candidates
    for f in findings:
        if f.get("protocol") and "CAN" in f["protocol"]:
            print(f"DEBUG: Found {f.get('rule_id')} ({f.get('message')}) at pkt {f.get('packet_id')}")

# Look for ETH_V008
arp_pkt = None
for f in findings:
    if f.get("rule_id") == "ETH_V008":
        arp_pkt = f.get("packet_id")
        print(f"SUCCESS: ETH_V008 found at pkt {arp_pkt}")

if not arp_pkt:
    print("FAILURE: ETH_V008 NOT FOUND!")
