import sys, json
sys.path.insert(0, '.')
from backend.tools.automotive_pcap.pcap_reader import PcapAnalyzer

print("=" * 60)
print("TEST 1: master_diagnostic_v4_4k.pcap (first 30 pkts)")
print("=" * 60)
result = PcapAnalyzer.analyze_pcap('master_diagnostic_v4_4k.pcap', max_packets=30)

pkt_types = {}
for p in result['packets']:
    proto = p['protocol']
    pkt_types[proto] = pkt_types.get(proto, 0) + 1

print(f"Packet protocol distribution: {json.dumps(pkt_types, indent=2)}")
print(f"Total findings: {len(result['findings'])}")

# Check for Packet_metaclass
if 'Packet_metaclass' in pkt_types:
    print("ERROR: Packet_metaclass still present!")
else:
    print("OK: No Packet_metaclass in protocols")

# Show sample packets
print("\nSample packets:")
for p in result['packets'][:5]:
    print(f"  #{p['id']}: protocol={p['protocol']}, auto_type={p['auto_type']}, len={p['length']}")

# Show findings by protocol
finding_protos = {}
for f in result['findings']:
    proto = f.get('protocol', 'UNKNOWN')
    finding_protos[proto] = finding_protos.get(proto, 0) + 1
print(f"\nFindings by protocol: {json.dumps(finding_protos, indent=2)}")

print("\n" + "=" * 60)
print("TEST 2: master_test_suite.pcap (multi-protocol)")
print("=" * 60)
result2 = PcapAnalyzer.analyze_pcap('tests/pcaps/master_test_suite.pcap', max_packets=50)
pkt_types2 = {}
for p in result2['packets']:
    pkt_types2[p['protocol']] = pkt_types2.get(p['protocol'], 0) + 1
print(f"Packet types: {pkt_types2}")

finding_protos2 = {}
for f in result2['findings']:
    proto = f.get('protocol', 'UNKNOWN')
    finding_protos2[proto] = finding_protos2.get(proto, 0) + 1
print(f"Findings: {json.dumps(finding_protos2, indent=2)}")
