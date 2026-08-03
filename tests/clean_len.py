import sys, json
sys.path.insert(0, '.')
try:
    from scapy.all import rdpcap, Raw
    from scapy.layers.can import CAN
    pkts = rdpcap('master_diagnostic_v4_4k.pcap', count=20)
    out = {}
    for i, p in enumerate(pkts):
        if p.haslayer(CAN):
            c = p[CAN]
            is_fd = getattr(c, 'brs', 0) == 1
            if is_fd:
                out = {
                    'dir': dir(c),
                    'fields': getattr(c, 'fields', {}),
                    'length_attr': getattr(c, 'length', None),
                    'dlc_attr': getattr(c, 'dlc', None)
                }
                break
    with open('canfd_len.json', 'w') as f:
        json.dump(out, f)
except Exception as e:
    import traceback
    with open('canfd_len.json', 'w') as f:
        json.dump({'error': str(e)}, f)
