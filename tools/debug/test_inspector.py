
import os
import sys
import json
from backend.tools.automotive_pcap.pcap_reader import PcapAnalyzer

pcap_path = os.path.join("test_scripts", "master_diagnostic_v4_4k.pcap")
result = PcapAnalyzer.analyze_pcap(pcap_path, max_packets=4000)
findings = result.get("findings", [])

with open("findings.json", "w") as f:
    json.dump(findings, f, indent=2)

print(f"Total findings: {len(findings)}")

