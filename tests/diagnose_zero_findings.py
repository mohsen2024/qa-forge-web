import sys
import os
# Ensure we can import from backend
sys.path.append(os.getcwd())

from backend.tools.automotive_pcap.pcap_reader import PcapAnalyzer

pcap_path = os.path.join("test_scripts", "master_diagnostic_v4_4k.pcap")
if not os.path.exists(pcap_path):
    print(f"Error: {pcap_path} not found")
    sys.exit(1)

print(f"Analyzing {pcap_path}...")
result = PcapAnalyzer.analyze_pcap(pcap_path, max_packets=4000)

print(f"Total Packets: {result['total_packets']}")
print(f"Total Findings: {len(result['findings'])}")

for f in result['findings'][:5]:
    print(f"Finding: {f.get('rule_id')} - {f.get('message')}")
