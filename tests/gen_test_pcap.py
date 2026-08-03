from scapy.all import Ether, IP, TCP, UDP, Raw, wrpcap
try:
    from scapy.layers.can import CAN
except ImportError:
    CAN = None
import time

def generate_test_pcap(filename="v2_rules_test.pcap"):
    packets = []
    
    # 1. UDP Flood (Rule ETH_V004 - threshold 20)
    print("Generating UDP Flood (25 packets)...")
    src_ip = "192.168.1.100"
    dst_ip = "192.168.1.1"
    for i in range(25):
        pkt = Ether()/IP(src=src_ip, dst=dst_ip)/UDP(sport=1234, dport=5678)/Raw(load=b"flood payload")
        pkt.time = 0.1 + (i * 0.01)
        packets.append(pkt)

    # 2. DoIP Sequence Violation (Rule DOIP_V001)
    # Sending Diagnostic Message (0x8001) before Routing Activation
    print("Generating DoIP Sequence Violation...")
    doip_hdr = b"\x02\xfd\x80\x01\x00\x00\x00\x02" # Version 2, Payload 0x8001, Length 2
    uds_req = b"\x10\x03" # DiagnosticSessionControl (Extended)
    pkt = Ether()/IP(src=src_ip, dst=dst_ip)/TCP(sport=54321, dport=13400)/Raw(load=doip_hdr + uds_req)
    pkt.time = 1.0
    packets.append(pkt)

    # 3. UDS Session Drop (Rule UDS_V005 - timeout 5.0s)
    print("Generating UDS Session Drop...")
    # Packet A: Start session
    pkt1 = Ether()/IP(src=src_ip, dst=dst_ip)/TCP(sport=54322, dport=13400)/Raw(load=b"\x02\xfd\x80\x01\x00\x00\x00\x02\x10\x03")
    pkt1.time = 2.0
    packets.append(pkt1)
    # Packet B: Send something else 6 seconds later (no TesterPresent in between)
    pkt2 = Ether()/IP(src=src_ip, dst=dst_ip)/TCP(sport=54322, dport=13400)/Raw(load=b"\x02\xfd\x80\x01\x00\x00\x00\x02\x22\xf1\x90")
    pkt2.time = 8.1
    packets.append(pkt2)

    # 4. PTP Jitter (Rule PTP_V001 - max_jitter_us 5000)
    print("Generating PTP Jitter...")
    # Packet 1 (Base)
    pkt1 = Ether()/IP(src=src_ip, dst="224.0.1.129")/UDP(sport=319, dport=319)/Raw(load=b"\x00" * 44)
    pkt1.time = 10.0
    packets.append(pkt1)
    # Packet 2 (125ms + 10ms jitter = 135ms)
    pkt2 = Ether()/IP(src=src_ip, dst="224.0.1.129")/UDP(sport=319, dport=319)/Raw(load=b"\x00" * 44)
    pkt2.time = 10.135 
    packets.append(pkt2)

    # 5. CAN Timing Violation (Rule CAN_0x123 - cycle_ms 100)
    if CAN:
        print("Generating CAN Timing Violation...")
        # Packet 1
        pkt1 = CAN(identifier=0x123, data=b"\x11\x22\x33\x44")
        pkt1.time = 11.0
        packets.append(pkt1)
        # Packet 2 (Wait 200ms instead of 100ms)
        pkt2 = CAN(identifier=0x123, data=b"\x11\x22\x33\x44")
        pkt2.time = 11.200
        packets.append(pkt2)
    else:
        print("Skipping CAN (layer not available).")

    wrpcap(filename, packets)
    print(f"Success! Generated {filename}")

if __name__ == "__main__":
    generate_test_pcap()
