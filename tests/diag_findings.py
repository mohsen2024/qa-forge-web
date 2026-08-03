import sys, json
sys.path.insert(0, '.')
from backend.tools.automotive_pcap.pcap_reader import PcapAnalyzer

# Test with the large 4k PCAP that has all protocols
result = PcapAnalyzer.analyze_pcap('master_diagnostic_v4_4k.pcap', max_packets=50)
findings = result['findings']
protos = {}
for f in findings:
    p = f.get('protocol', 'UNKNOWN')
    protos[p] = protos.get(p, 0) + 1

print('FINDINGS BY PROTOCOL:', json.dumps(protos, indent=2))
print('TOTAL FINDINGS:', len(findings))
print()
print('SAMPLE FINDINGS:')
for f in findings[:10]:
    print(f"  proto={f.get('protocol')}, sev={f.get('severity')}, offset={f.get('offset')}, len={f.get('length')}")
    print(f"  msg={str(f.get('message'))[:80]}")
    print()

# Also check packet types
pkt_types = {}
for p in result['packets']:
    t = p.get('auto_type', 'Unknown')
    pkt_types[t] = pkt_types.get(t, 0) + 1
print('PACKET TYPES:', json.dumps(pkt_types, indent=2))
