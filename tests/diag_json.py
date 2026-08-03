import sys, json
sys.path.insert(0, '.')
try:
    from scapy.all import rdpcap, Raw
    from scapy.layers.can import CAN
    from backend.tools.automotive_pcap.pcap_reader import PcapAnalyzer
    
    out = {}
    
    # 1. CANFD Length debug
    pkts = rdpcap('master_diagnostic_v4_4k.pcap', count=2000)
    canfd = [p for p in pkts if p.haslayer(CAN) and getattr(p[CAN], 'brs', 0) == 1]
    if canfd:
        p = canfd[0]
        c = p[CAN]
        out['canfd_debug'] = {
            'found': True,
            'p_len': len(bytes(p)),
            'c_len': len(bytes(c)),
            'c_attr_length': getattr(c, 'length', None),
            'c_dlc': getattr(c, 'dlc', None),
            'has_data': hasattr(c, 'data') and c.data is not None,
            'has_raw': p.haslayer(Raw),
            'raw_len': len(p[Raw].load) if p.haslayer(Raw) else 0
        }
    else:
        out['canfd_debug'] = {'found': False}
        
    # 2. End-to-end findings
    res = PcapAnalyzer.analyze_pcap('master_diagnostic_v4_4k.pcap', max_packets=4000)
    out['total_packets'] = len(res['packets'])
    out['total_findings'] = len(res['findings'])
    out['findings'] = [
        f"{f.get('protocol')} - {f.get('message')}"
        for f in res['findings']
    ]
    
    with open('debug_out.json', 'w') as f:
        json.dump(out, f, indent=2)
except Exception as e:
    with open('debug_out.json', 'w') as f:
        json.dump({'error': str(e)}, f)
