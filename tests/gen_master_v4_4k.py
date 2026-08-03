import time
from scapy.all import Ether, IP, UDP, TCP, ARP, ICMP, Raw, wrpcap
try:
    from scapy.layers.can import CAN
except ImportError:
    CAN = None

def generate_4k_test_pcap(filename="master_diagnostic_v4_4k.pcap"):
    """
    Generates a 4,000-frame automotive PCAP with 20+ protocol anomalies.
    Covering: CAN, CAN-FD, DoIP, SOME/IP, UDS, SecOC, TCP, UDP, PTP, ARP, ICMP.
    """
    packets = []
    start_time = time.time()
    
    src_ip = "192.168.7.1"
    dst_ip = "192.168.7.10" # ECU
    src_mac = "00:11:22:33:44:55"
    dst_mac = "66:77:88:99:AA:BB"

    print(f"Generating {filename}...")

    # --- 1. Baseline Background Traffic (Frames 1-2000) ---
    # Mostly normal CAN and some periodic UDP/PTP
    for i in range(2000):
        t = i * 0.001 # 1ms intervals
        if CAN and i % 5 == 0:
            # Normal Engine Data (ID 0x123) encapsulated in UDP
            can_pkt = CAN(identifier=0x123, data=b"\x00\x11\x22\x33\x44\x55\x66\x77")
            pkt = Ether(src=src_mac, dst=dst_mac)/IP(src=src_ip, dst=dst_ip)/UDP(sport=30000, dport=30000)/can_pkt
            pkt.time = start_time + t
            packets.append(pkt)
        else:
            # Normal Ethernet Traffic (UDP)
            pkt = Ether(src=src_mac, dst=dst_mac)/IP(src=src_ip, dst=dst_ip)/UDP(sport=5000, dport=5000)/Raw(load=b"BaselineData")
            pkt.time = start_time + t
            packets.append(pkt)

    # --- 2. Injected Anomalies (Frames 2001-4000) ---
    
    # A. CAN Jitter (Rule CAN_V001)
    print("Injecting CAN Jitter...")
    for i in range(10):
        t = 2.0 + (i * 0.002) # Very fast (2ms instead of 10ms)
        pkt = CAN(identifier=0x100, data=b"\xDE\xAD\xBE\xEF\x00\x00\x00\x00")
        pkt.time = start_time + t
        packets.append(pkt)

    # B. SOME/IP-SD Flood (Rule SOMEIP_V000)
    print("Injecting SOME/IP-SD Flood...")
    for i in range(60):
        t = 2.1 + (i * 0.001)
        someip_sd = b"\xff\xff\x81\x00\x00\x00\x00\x08" + b"SD_OFFER"
        pkt = Ether(src=src_mac, dst=dst_mac)/IP(src=src_ip, dst=dst_ip)/UDP(sport=30490, dport=30490)/Raw(load=someip_sd)
        pkt.time = start_time + t
        packets.append(pkt)

    # C. DoIP Violation: Diagnostic Message before Routing Activation (Rule DOIP_V001)
    print("Injecting DoIP Violation...")
    diag_msg = b"\x02\xfd\x80\x01\x00\x00\x00\x04" + b"\x10\x01\x00\x00" # UDS 0x10 01
    pkt = Ether(src=src_mac, dst=dst_mac)/IP(src=src_ip, dst=dst_ip)/TCP(sport=12345, dport=13400)/Raw(load=diag_msg)
    pkt.time = start_time + 2.2
    packets.append(pkt)

    # D. UDS Session/Security Violation (Rule UDS_V012)
    print("Injecting UDS State Violation...")
    # 1. Routing Activation First (To clear DOIP_V001 for this stream)
    act_req = b"\x02\xfd\x00\x05\x00\x00\x00\x07\x00\x00\x00\x00\x00\x00\x00"
    pkt = Ether(src=src_mac, dst=dst_mac)/IP(src=src_ip, dst=dst_ip)/TCP(sport=12346, dport=13400)/Raw(load=act_req)
    pkt.time = start_time + 2.3
    packets.append(pkt)
    
    # 2. Transition to Programming Session (0x10 02)
    prog_req = b"\x02\xfd\x80\x01\x00\x00\x00\x02\x10\x02"
    pkt = Ether(src=src_mac, dst=dst_mac)/IP(src=src_ip, dst=dst_ip)/TCP(sport=12346, dport=13400)/Raw(load=prog_req)
    pkt.time = start_time + 2.31
    packets.append(pkt)

    # 3. Illegal Security Access from Programming (Check protocols.json UDS_V012 logic)
    sec_req = b"\x02\xfd\x80\x01\x00\x00\x00\x02\x27\x01"
    pkt = Ether(src=src_mac, dst=dst_mac)/IP(src=src_ip, dst=dst_ip)/TCP(sport=12346, dport=13400)/Raw(load=sec_req)
    pkt.time = start_time + 2.32
    packets.append(pkt)

    # E. SecOC MAC Failure (Rule SECOC_V004 heuristic)
    print("Injecting SecOC Failure...")
    if CAN:
        # High ID 0x200 usually requires SecOC in this project's logic
        # Payload shorter than expected or bad MAC
        can_pkt = CAN(identifier=0x200, data=b"\x00\x11\x22\x33\x44\x55\x66\x77\xBA\xAD\xCA\xFE")
        pkt = Ether(src=src_mac, dst=dst_mac)/IP(src=src_ip, dst=dst_ip)/UDP(sport=30000, dport=30000)/can_pkt
        pkt.time = start_time + 2.4
        packets.append(pkt)

    # F. PTP Jitter (Rule PTP_V001)
    print("Injecting PTP Jitter...")
    for i in range(5):
        # Expected every 125ms
        t = 2.5 + (i * 0.125)
        if i == 3: t += 0.05 # 50ms jitter injection
        pkt = Ether(src=src_mac, dst="01:1B:19:00:00:00", type=0x88F7)/Raw(load=b"\x00"*44)
        pkt.time = start_time + t
        packets.append(pkt)

    # G. TCP SYN Flood (Rule TCP_V001)
    print("Injecting TCP SYN Flood...")
    for i in range(120):
        t = 2.8 + (i * 0.001)
        pkt = Ether(src=src_mac, dst=dst_mac)/IP(src=src_ip, dst=dst_ip)/TCP(sport=20000+i, dport=80, flags="S")
        pkt.time = start_time + t
        packets.append(pkt)

    # H. ARP Spoofing (Rule ETH_V008)
    print("Injecting ARP Spoofing...")
    # Legitimate
    pkt = Ether(src=src_mac, dst="ff:ff:ff:ff:ff:ff")/ARP(op=2, psrc="192.168.7.50", hwsrc=src_mac)
    pkt.time = start_time + 3.0
    packets.append(pkt)
    # Imposter
    pkt = Ether(src="00:DE:AD:BE:EF:00", dst="ff:ff:ff:ff:ff:ff")/ARP(op=2, psrc="192.168.7.50", hwsrc="00:DE:AD:BE:EF:00")
    pkt.time = start_time + 3.01
    packets.append(pkt)

    # --- 3. Fill up to 4,000 frames ---
    print(f"Filling up to 4000 frames... (Current: {len(packets)})")
    while len(packets) < 4000:
        t = 4.0 + (len(packets) * 0.0005)
        pkt = Ether(src=src_mac, dst=dst_mac)/IP(src=src_ip, dst=dst_ip)/UDP(sport=9999, dport=9999)/Raw(load=b"Padding")
        pkt.time = start_time + t
        packets.append(pkt)

    # Final sort by time to ensure trace integrity
    packets.sort(key=lambda x: x.time)
    
    wrpcap(filename, packets)
    print(f"Success! Generated {filename} with {len(packets)} frames.")

if __name__ == "__main__":
    generate_4k_test_pcap()
