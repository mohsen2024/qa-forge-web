from scapy.all import Ether, IP, UDP, Raw, wrpcap
try:
    from scapy.layers.can import CAN
except ImportError:
    CAN = None

def generate_multi_proto_pcap(filename="multi_protocol_test.pcap"):
    packets = []
    src_ip = "10.0.0.1"
    dst_ip = "10.0.0.255"

    # 1. SOME/IP-SD Offer Storming (Rule SOMEIP_V002 - threshold 10)
    print("Generating SOME/IP-SD Offer Storming (12 offers)...")
    for i in range(12):
        # SOME/IP Header (8 bytes) + SD payload
        # Service ID 0xFFFF (SD), Method ID 0x8100 (Offer)
        someip_hdr = b"\xff\xff\x81\x00\x00\x00\x00\x08" 
        sd_payload = b"\x01\x02\x03\x04\x05\x06\x07\x08" # Dummy SD
        pkt = Ether()/IP(src=src_ip, dst=dst_ip)/UDP(sport=30490, dport=30490)/Raw(load=someip_hdr + sd_payload)
        pkt.time = 0.1 * i
        # Add "SOME/IP" to summary for analyzer
        packets.append(pkt)

    # 2. LIN Heuristics (Rule LIN_V001/V002)
    # Since scapy lacks native LIN, we'll add a Raw packet with a summary-triggering name
    print("Generating LIN frames (Heuristic)...")
    for i in range(5):
        pkt = Ether()/Raw(load=f"LIN Frame ID:0x33 Sync:0x55 Checksum:0xAA".encode())
        pkt.time = 2.0 + (i * 0.02)
        packets.append(pkt)

    # 3. FlexRay Heuristics (Rule FR_V001/V002)
    print("Generating FlexRay frames (Heuristic)...")
    for i in range(5):
        pkt = Ether()/Raw(load=f"FlexRay Slot:1 Cycle:{i} AF1".encode())
        pkt.time = 3.0 + (i * 0.005)
        packets.append(pkt)

    # 4. SecOC (Rule SecOC logic)
    if CAN:
        print("Generating SecOC Integrity Violation (CAN-FD)...")
        # Frame with correct ID but malformed SecOC tag
        # We'll rely on the SecOCAuditor in the engine to flag this
        pkt = CAN(identifier=0x200, data=b"\x01\x02\x03\x04\x05\x06\x07\x08\x00\x00\x0BAD\xDA\xDA") # BAD DATA
        pkt.time = 4.0
        packets.append(pkt)

    wrpcap(filename, packets)
    print(f"Success! Generated {filename}")

if __name__ == "__main__":
    generate_multi_proto_pcap()
