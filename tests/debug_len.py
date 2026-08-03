import sys, json
sys.path.insert(0, '.')
try:
    from scapy.all import rdpcap, Raw
    from scapy.layers.can import CAN
    pkts = rdpcap('master_diagnostic_v4_4k.pcap', count=20)
    for i, p in enumerate(pkts):
        if p.haslayer(CAN):
            c = p[CAN]
            is_fd = getattr(c, 'brs', 0) == 1
            if is_fd:
                print(f"CANFD pkt {i}:")
                print(f"  dir(c) = {dir(c)}")
                print(f"  c.fields = {c.fields}")
                try: print(f"  len(bytes(c.payload)) = {len(bytes(c.payload))}")
                except: pass
                break
except Exception as e:
    import traceback
    traceback.print_exc()
