import json
from backend.tools.automotive_pcap.pcap_reader import PcapAnalyzer

kb_path = "backend/knowledge/protocols.json"
pcap_path = "master_diagnostic_v4_4k.pcap"

print(f"Analyzing {pcap_path}...")
results = PcapAnalyzer.analyze_pcap(pcap_path)

print(f"Total findings: {len(results['findings'])}")
found = False
for f in results["findings"]:
    if "ETH_V008" in str(f.get("rule_id")):
        print(f"SUCCESS: Found ETH_V008 at packet {f['packet_id']}: {f['message']}")
        found = True

if not found:
    print("FAILURE: ETH_V008 not found in results.")
    # Check if ANY Ethernet rules triggered
    eth_findings = [f for f in results["findings"] if "ETH" in str(f.get("rule_id"))]
    print(f"Ethernet findings detected: {len(eth_findings)}")
    for ef in eth_findings:
        print(f"  - {ef['rule_id']}: {ef['message']}")
