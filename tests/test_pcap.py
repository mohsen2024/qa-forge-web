import sys, json
sys.path.insert(0, '.')
try:
    from backend.tools.automotive_pcap.pcap_reader import PcapAnalyzer
    res = PcapAnalyzer.analyze_pcap('various_protocols_demo.pcap')
    findings = res.get('findings', [])
    print(f'Total Findings: {len(findings)}')
    for i, f in enumerate(findings):
        print(f'{i+1}. {f["protocol"]} \t- {f["message"]}')
except Exception as e:
    import traceback
    traceback.print_exc()
