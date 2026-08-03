"""
Generate a 1000-frame demo PCAP with diverse automotive & network anomalies.
Saved to: uploads/demo_anomalies_1000.pcap
"""
import sys, os, random, struct, time as time_mod
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

def make_someip(src_ip, dst_ip, sport, dport,
                service_id=0x0123, method_id=0x0001,
                msg_type=0x00, return_code=0x00, payload=b""):
    from scapy.all import Ether, IP, UDP, Raw
    header = struct.pack(">HHIHBBBB",
        service_id, method_id,        # Message ID
        8 + len(payload),             # Length
        0x0001,                       # Request ID
        0x01, 0xE1,                   # Protocol / Interface version
        msg_type, return_code,
    )
    return Ether()/IP(src=src_ip, dst=dst_ip)/UDP(sport=sport, dport=dport)/Raw(header + payload)

def make_doip(src_ip, dst_ip, payload_type, uds=b""):
    from scapy.all import Ether, IP, TCP, Raw
    header = struct.pack(">BBHI", 0x02, 0xFD, payload_type, len(uds))
    return Ether()/IP(src=src_ip, dst=dst_ip)/TCP(sport=55000, dport=13400, flags="PA", seq=random.randint(1,99999))/Raw(header + uds)

def build_pcap():
    from scapy.all import Ether, IP, TCP, UDP, ICMP, ARP, Raw, wrpcap
    try:
        from scapy.all import load_layer, load_contrib
        load_layer("can"); load_contrib("isotp")
        from scapy.layers.can import CAN
        has_can = True
    except Exception:
        has_can = False

    pkts = []
    t = 1700000000.0

    nodes = ["192.168.1.10", "192.168.1.20", "192.168.1.30", "10.0.0.1", "10.0.0.2"]
    gw    = "192.168.1.1"

    # ── 1. Normal TCP traffic (100 packets) ─────────────────────────────────
    for i in range(100):
        src = random.choice(nodes)
        dst = random.choice([n for n in nodes if n != src])
        sport = random.randint(40000, 60000)
        p = Ether()/IP(src=src, dst=dst)/TCP(sport=sport, dport=443, flags="PA", seq=1000+i*100, ack=1)/Raw(os.urandom(random.randint(40, 200)))
        p.time = t + i * 0.01
        pkts.append(p)

    # ── 2. TCP Retransmissions (50 packets — same SEQ repeated) ─────────────
    for i in range(50):
        p = Ether()/IP(src="192.168.1.10", dst=gw)/TCP(sport=12345, dport=80, flags="PA", seq=5000, ack=1)/Raw(b"GET / HTTP/1.1\r\n")
        p.time = t + 1.0 + i * 0.05
        pkts.append(p)

    # ── 3. RST Flood (20 packets) ────────────────────────────────────────────
    for i in range(20):
        p = Ether()/IP(src="10.0.0.99", dst=gw)/TCP(sport=random.randint(1024,65535), dport=8080, flags="R")
        p.time = t + 2.0 + i * 0.01
        pkts.append(p)

    # ── 4. Port Scan (SYNs to 15 different ports, same src) ─────────────────
    targets = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 5432, 6379, 8080, 8443]
    for i, dport in enumerate(targets):
        p = Ether()/IP(src="10.0.0.77", dst="192.168.1.30")/TCP(sport=44444, dport=dport, flags="S")
        p.time = t + 3.0 + i * 0.02
        pkts.append(p)

    # ── 5. Unanswered SYNs (10 packets — no SYN-ACK follows) ────────────────
    for i in range(10):
        p = Ether()/IP(src="10.0.0.50", dst="172.16.0.1")/TCP(sport=55100+i, dport=8888, flags="S")
        p.time = t + 4.0 + i * 0.1
        pkts.append(p)

    # ── 6. ICMP Ping sweep (30 packets) ─────────────────────────────────────
    for i in range(30):
        p = Ether()/IP(src="10.0.0.100", dst=f"192.168.1.{i+1}")/ICMP()
        p.time = t + 5.0 + i * 0.05
        pkts.append(p)

    # ── 7. Oversized packets (jumbo frames >1400B, 20 packets) ───────────────
    for i in range(20):
        src, dst = random.choice(nodes), random.choice(nodes)
        p = Ether()/IP(src=src, dst=dst)/TCP(sport=55555, dport=1234, flags="PA", seq=i*2000)/Raw(os.urandom(1500))
        p.time = t + 6.0 + i * 0.03
        pkts.append(p)

    # ── 8. UDP Flood (50 packets, same src) ─────────────────────────────────
    for i in range(50):
        p = Ether()/IP(src="10.0.0.200", dst="255.255.255.255")/UDP(sport=12345, dport=9999)/Raw(os.urandom(100))
        p.time = t + 7.0 + i * 0.005
        pkts.append(p)

    # ── 9. ARP broadcasts (20 packets) ──────────────────────────────────────
    for i in range(20):
        p = Ether(dst="ff:ff:ff:ff:ff:ff")/ARP(pdst=f"192.168.1.{random.randint(1,254)}")
        p.time = t + 8.0 + i * 0.1
        pkts.append(p)

    # ── 10. DoIP — Diagnostic BEFORE Routing Activation (no 0x0006 first) ───
    for i in range(15):
        uds = bytes([0x10, 0x03])  # DiagnosticSessionControl - Extended
        p = make_doip("192.168.1.10", "192.168.1.20", 0x8001, uds)
        p.time = t + 9.0 + i * 0.1
        pkts.append(p)

    # Then proper activation
    p = make_doip("192.168.1.10", "192.168.1.20", 0x0006)
    p.time = t + 10.5
    pkts.append(p)

    # ── 11. DoIP — UDS Negative Responses (NRC 0x35 = invalidKey) ───────────
    for i in range(8):
        uds_nrc = bytes([0x7F, 0x27, 0x35])  # Neg response to SecurityAccess, invalidKey
        p = make_doip("192.168.1.20", "192.168.1.10", 0x8001, uds_nrc)
        p.time = t + 11.0 + i * 0.2
        pkts.append(p)

    # ── 12. SOME/IP — Request before Offer (pre-offer violation) ─────────────
    for i in range(10):
        p = make_someip("10.0.0.1", "10.0.0.2", 30490, 30490,
                        service_id=0x0101, method_id=0x0001,
                        msg_type=0x00)  # Request
        p.time = t + 12.0 + i * 0.1
        pkts.append(p)

    # Then the offer (late)
    p = make_someip("10.0.0.2", "239.0.0.0", 30490, 30490,
                    service_id=0x0101, method_id=0xFFFF,
                    msg_type=0x02)  # SD Offer
    p.time = t + 13.5
    pkts.append(p)

    # ── 13. SOME/IP — Error return codes ─────────────────────────────────────
    for i in range(10):
        p = make_someip("10.0.0.2", "10.0.0.1", 30491, 30490,
                        service_id=0x0202, method_id=0x0010,
                        msg_type=0x80, return_code=0x01)  # Generic error
        p.time = t + 14.0 + i * 0.15
        pkts.append(p)

    # ── 14. SOME/IP — Malformed short message ────────────────────────────────
    from scapy.all import Ether, IP, UDP, Raw
    for i in range(5):
        p = Ether()/IP(src="10.0.0.3", dst="10.0.0.4")/UDP(sport=30492, dport=30492)/Raw(b"\x01\x02\x03")  # < 8 bytes
        p.time = t + 15.0 + i * 0.1
        pkts.append(p)

    # ── 15. CAN frames (if available) ────────────────────────────────────────
    if has_can:
        for i in range(80):
            can_id = random.choice([0x100, 0x1A0, 0x2B0, 0x3C0, 0x7DF, 0x18DA00F1])
            data = os.urandom(8)
            p = CAN(identifier=can_id, data=data, flags=0)
            p.time = t + 16.0 + i * 0.005
            pkts.append(p)

        # CAN ISO-TP: First Frame (multi-packet UDS)
        p_ff = CAN(identifier=0x7E0, data=bytes([0x10, 0x0A, 0x10, 0x03, 0x00, 0x00, 0x00, 0x00]), flags=0)
        p_ff.time = t + 17.0
        pkts.append(p_ff)
        for i in range(3):
            p_cf = CAN(identifier=0x7E0, data=bytes([0x21 + i, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00]), flags=0)
            p_cf.time = t + 17.0 + (i+1)*0.002
            pkts.append(p_cf)
    else:
        print("[INFO] CAN layer not available, skipping CAN packets")

    # ── 16. Mixed background normal traffic to reach ~1000 ───────────────────
    while len(pkts) < 1000:
        src = random.choice(nodes)
        # FIX: resample dst until it differs — never skip the append (infinite-loop fix)
        dst = src
        while dst == src:
            dst = random.choice(nodes)
        proto = random.choice(["tcp", "udp"])
        if proto == "tcp":
            p = Ether()/IP(src=src, dst=dst)/TCP(sport=random.randint(1024,60000), dport=random.choice([80,443,8080,8443]), flags="PA", seq=random.randint(1,999999))/Raw(os.urandom(random.randint(20,300)))
        else:
            p = Ether()/IP(src=src, dst=dst)/UDP(sport=random.randint(1024,60000), dport=random.choice([53,123,5353,30490]))/Raw(os.urandom(random.randint(20,200)))
        p.time = t + 18.0 + len(pkts) * 0.002
        pkts.append(p)

    # Sort by timestamp and write
    pkts.sort(key=lambda p: float(p.time))
    out_path = os.path.join("uploads", "demo_anomalies_1000.pcap")
    wrpcap(out_path, pkts)
    print(f"[OK] Wrote {len(pkts)} packets -- {out_path}")
    return out_path

if __name__ == "__main__":
    os.makedirs("uploads", exist_ok=True)
    path = build_pcap()

    print("\n[Running expert analysis on generated PCAP...]\n")
    from backend.tools.automotive_pcap.pcap_reader import PcapAnalyzer
    result = PcapAnalyzer.analyze_pcap(path, max_packets=1000)
    s = result["summary"]
    print(f"  Packets parsed : {s['total_packets_parsed']}")
    print(f"  Conversations  : {s['unique_conversations']}")
    print(f"  Expert findings: {s['expert_findings']}")
    print()
    print("=== TOP FINDINGS ===")
    for f in result["findings"][:20]:
        print(f"  [{f['severity']:8}] #{f['packet_id']:4d} | {f['protocol']:12} | {f['message']}")
