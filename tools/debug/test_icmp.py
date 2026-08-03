import json
from backend.tools.automotive_pcap.pcap_reader import PcapAnalyzer

analysis = PcapAnalyzer.analyze_pcap('tests/pcaps/FAIL_ICMP_V001.pcap')
findings = [f.get('rule_id') for f in analysis['findings']]
print(f'ICMP_V001 findings: {findings}')
print(f'Total packets: {analysis["total_packets"]}')

with open('tests/test_scenarios.json') as f:
    r = json.load(f)['ICMP_V001']
    print(json.dumps(r, indent=2))
