import sys
import json
import os
from backend.tools.automotive_pcap.pcap_reader import PcapAnalyzer

pcap_path = "tests/someip_sd_errors.pcap"
results = PcapAnalyzer.analyze_pcap(pcap_path)

findings = results.get("findings", [])
print(f"Total findings: {len(findings)}")
for f in findings:
    print(f"[{f.get('severity')}] {f.get('rule_id')}: {f.get('message')}")

found_rules = [f.get('rule_id') for f in findings]
if "SOMEIP_V004" in found_rules and "SOMEIP_V005" in found_rules:
    print("\nSUCCESS: BOTH SOME/IP ERROR RULES TRIGGERED!")
else:
    print("\nFAILURE: Missing rules.")
    if "SOMEIP_V004" not in found_rules: print("- Missing SOMEIP_V004")
    if "SOMEIP_V005" not in found_rules: print("- Missing SOMEIP_V005")
