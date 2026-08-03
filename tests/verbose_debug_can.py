import os
import sys
from backend.tools.automotive_pcap.pcap_reader import PcapAnalyzer

pcap_path = "tests/master_diagnostic_v4_4k.pcap"
result = PcapAnalyzer.analyze_pcap(pcap_path, max_packets=4000)
findings = result.get("findings", [])

print(f"Total findings: {len(findings)}")
for f in findings:
    if f.get("rule_id") == "CAN_V002":
        print(f"DEBUG: Found {f.get('rule_id')} at pkt {f.get('packet_id')}")
    if f.get("rule_id") == "CAN_V001":
        print(f"DEBUG: Found {f.get('rule_id')} at pkt {f.get('packet_id')}")

# Check TCP/SOMEIP
floods = [f for f in findings if f.get("rule_id") in ["TCP_V001", "SOMEIP_V000"]]
print(f"Flood findings: {len(floods)}")
