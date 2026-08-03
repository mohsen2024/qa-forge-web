import sys
sys.path.insert(0, '.')
from backend.tools.automotive_pcap.pcap_reader import PcapAnalyzer

try:
    res = PcapAnalyzer.analyze_pcap('tests/pcaps/master_test_suite.pcap')
    pkts = res['packets']
    print(f"Total Packets: {len(pkts)}")
    for p in pkts:
        if p['auto_type'] not in ['Other', 'CAN', 'CANFD']:
            print(f"ID: {p['id']}, Proto: {p['protocol']}, Type: {p['auto_type']}, Leng: {p.get('length')}")
            
    print("\nTotal Findings:", len(res['findings']))
    protos = {}
    for f in res['findings']:
        p = f.get('protocol', 'UNK')
        protos[p] = protos.get(p, 0) + 1
    print("Findings by protocol:", protos)
except Exception as e:
    import traceback
    traceback.print_exc()
