import sys
import os
sys.path.append(os.getcwd())
from backend.tools.automotive_pcap.pcap_reader import PcapAnalyzer

# DEBUG: Intensive tracing is enabled in rule_interpreter.py

r = PcapAnalyzer.analyze_pcap('test_scripts/master_diagnostic_v4_4k.pcap', max_packets=2000)
findings = r.get('findings', [])
rules = {f.get('rule_id') for f in findings if f.get('rule_id')}
print(f"Finding Rules in first 2000 packets: {rules}")
print(f"Findings Count: {len(findings)}")
