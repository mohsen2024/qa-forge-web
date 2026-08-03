import sys
sys.path.insert(0, '.')
from scapy.all import rdpcap, Raw
from scapy.layers.can import CAN

pkts = rdpcap('master_diagnostic_v4_4k.pcap')
canfd = [p for p in pkts if p.haslayer(CAN) and getattr(p[CAN], 'brs', 0) == 1]
if canfd:
    p = canfd[0]
    print("Found CANFD pkt")
    p.show()
    print("Length of p:", len(bytes(p)))
    print("Length of CAN:", len(bytes(p[CAN])))
    print("Length of payload:", getattr(p[CAN], 'length', 'N/A'))
    if p.haslayer(Raw):
        print("Has Raw:", len(p[Raw].load))
else:
    print("No CANFD found in 4k")

# Also check why only 4 findings are found.
from backend.tools.automotive_pcap.pcap_reader import PcapAnalyzer
res = PcapAnalyzer.analyze_pcap('master_diagnostic_v4_4k.pcap', max_packets=4000)
findings = res['findings']
print(f"Total packets parsed: {len(res['packets'])}")
print(f"Total findings: {len(findings)}")
for f in findings[:10]:
    print(f"{f.get('protocol')} - {f.get('message')}")
