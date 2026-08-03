import os
import sys
from backend.tools.automotive_pcap.pcap_reader import PcapAnalyzer

# Ensure we can load rules
pcap_path = "tests/master_diagnostic_v4_4k.pcap"
if not os.path.exists(pcap_path):
    print("PCAP missing!")
    sys.exit(1)

result = PcapAnalyzer.analyze_pcap(pcap_path, max_packets=4000)
findings = result.get("findings", [])

for f in findings:
    if "ARP" in f.get("protocol", "") or "ARP" in f.get("rule_id", "") or "ETH_V008" in f.get("rule_id", ""):
        print(f"DEBUG ARP FINDING: ID={f.get('rule_id')} Msg={f.get('message')}")

arp_targets = [f for f in findings if f.get("rule_id") == "ETH_V008"]
if arp_targets:
    print(f"SUCCESS: Found {len(arp_targets)} ARP Spoofing findings.")
else:
    print("FAILURE: No ETH_V008 findings detected.")
