import sys
sys.path.insert(0, '.')
from backend.tools.automotive_pcap.pcap_reader import PcapAnalyzer

print("=== Testing master_test_suite.pcap ===")
try:
    result = PcapAnalyzer.analyze_pcap('tests/pcaps/master_test_suite.pcap')
    packets = result['packets']
    findings = result['findings']
    print(f"SUCCESS - Packets: {len(packets)}, Findings: {len(findings)}")
    print("\n--- Packets ---")
    for p in packets:
        print(f"  Pkt {p['id']}: auto_type={p['auto_type']}, length={p['length']}, proto={p['protocol']}")
    print("\n--- Findings ---")
    for f in findings:
        print(f"  [{f.get('severity','?')}] proto={f.get('protocol','?')}, offset={f.get('offset','?')}, length={f.get('length','?')}")
        print(f"     msg: {str(f.get('message',''))[:80]}")
except Exception as e:
    import traceback
    traceback.print_exc()

print("\n=== Testing compliance_canfd.pcap ===")
try:
    result = PcapAnalyzer.analyze_pcap('tests/pcaps/compliance_canfd.pcap')
    packets = result['packets']
    print(f"Packets: {len(packets)}")
    types = set(p['auto_type'] for p in packets)
    print(f"Types: {types}")
    canfd_pkts = [p for p in packets if p['auto_type'] == 'CANFD']
    print(f"CANFD packets: {len(canfd_pkts)}")
    for p in canfd_pkts:
        print(f"  ID={p['id']}, length={p['length']}")
except Exception as e:
    import traceback
    traceback.print_exc()
