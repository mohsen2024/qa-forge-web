import sys
sys.path.insert(0, '.')
from scapy.all import rdpcap, load_contrib
load_contrib('automotive.someip')
load_contrib('automotive.doip')

pkts = rdpcap('various_protocols_demo.pcap')
for i, p in enumerate(pkts):
    layers = [l.__name__ for l in p.layers()]
    parts = []
    if 'DoIP' in layers:
        for f in p['DoIP'].fields_desc:
            parts.append(f"{f.name}={getattr(p['DoIP'], f.name)}")
    elif 'SOMEIP' in layers:
        for f in p['SOMEIP'].fields_desc:
            parts.append(f"{f.name}={getattr(p['SOMEIP'], f.name)}")
    print(f"Pkt {i} Layers: {layers}")
    if parts:
        print(f"  Fields: {parts}")
