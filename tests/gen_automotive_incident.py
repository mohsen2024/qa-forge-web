import os
import sys
from scapy.all import Ether, IP, TCP, UDP, Raw, wrpcap
from scapy.layers.can import CAN

def generate_incident_pcap(output_path: str):
    packets = []
    t = 0.0

    print(f"Generating Real-World Automotive Incident: {output_path}")

    # Phase 1: Baseline (0.0 - 1.0s)
    # Powertrain CAN (0x100) @ 10ms
    for _ in range(100):
        pkt = CAN(identifier=0x100, data=b"\x01\x02\x03\x04\x00\x00\x00\x00")
        pkt.time = t
        packets.append(pkt)
        t += 0.01

    # SOME/IP-SD Offer (Normal Range) @ 100ms
    for _ in range(10):
        # 0x01 = OfferService, ServiceID=0x1234
        sd_payload = b"\x01\x00\x00\x00\x12\x34\x00\x01\xFF\xFF\xFF\xFF"
        pkt = Ether()/IP(src="192.168.7.2", dst="224.0.0.1")/UDP(sport=30490, dport=30490)/Raw(load=sd_payload)
        pkt.time = 0.1 * (_ + 1)
        packets.append(pkt)

    # Phase 2 Enhancement: TCP Sabotage
    for _ in range(5):
        # TCP Reset (RST) Attack
        pkt = Ether()/IP(src="192.168.7.50", dst="192.168.7.1")/TCP(sport=54321, dport=13400, flags="R")
        pkt.time = 1.45 + (_ * 0.01)
        packets.append(pkt)

    # Phase 3 Enhancement: UDS NRC & DoIP Compliance
    # 1. DoIP Reserved Byte Violation (Byte 2 non-zero)
    doip_bad_hdr = b"\x02\xfd\xFF\x01\x00\x00\x00\x02" # Byte 2 is 0xFF
    pkt = Ether()/IP(src="192.168.7.50", dst="192.168.7.1")/TCP(sport=54321, dport=13400, flags="PA")/Raw(load=doip_bad_hdr + b"\x10\x01")
    pkt.time = 1.55
    packets.append(pkt)

    # 2. UDS NRC 0x24 (Request Sequence Error)
    # ECU-B responds with NRC 0x24 (Sequence Error)
    uds_nrc_24 = b"\x7F\x27\x24" # 7F SID, 27 TargetSID, 24 NRC
    doip_nrc_24 = b"\x02\xfd\x80\x01\x00\x00\x00\x03"
    pkt = Ether()/IP(src="192.168.7.1", dst="192.168.7.50")/TCP(sport=13400, dport=54321, flags="PA")/Raw(load=doip_nrc_24 + uds_nrc_24)
    pkt.time = 1.75
    packets.append(pkt)

    # 3. UDS NRC 0x33 (Security Access Denied)
    uds_nrc_33 = b"\x7F\x27\x33"
    pkt = Ether()/IP(src="192.168.7.1", dst="192.168.7.50")/TCP(sport=13400, dport=54321, flags="PA")/Raw(load=doip_nrc_24 + uds_nrc_33)
    pkt.time = 1.95
    packets.append(pkt)

    # 4. UDS NRC 0x22 (Conditions Not Correct)
    uds_nrc_22 = b"\x7F\x31\x22" # RoutineControl NRC 0x22
    pkt = Ether()/IP(src="192.168.7.1", dst="192.168.7.50")/TCP(sport=13400, dport=54321, flags="PA")/Raw(load=doip_nrc_24 + uds_nrc_22)
    pkt.time = 2.05
    packets.append(pkt)

    # Phase 4 (Cyber-Physical) and Phase 5 (Unauthorized Service)
    # SOME/IP-SD: Unauthorized Service Offer (ServiceID 0x7777 - Fake Safety Service)
    sd_unauth = b"\x01\x00\x00\x00\x77\x77\x00\x01\xFF\xFF\xFF\xFF"
    pkt = Ether()/IP(src="192.168.7.66", dst="224.0.0.1")/UDP(sport=30490, dport=30490)/Raw(load=sd_unauth)
    pkt.time = 3.5
    packets.append(pkt)

    # Phase 4: Cyber-Physical (2.5s - 4.0s)
    # CAN Jitter (0x123 - Steering) @ 2ms (expected 20ms)
    # This should trigger CAN_V001
    t_jitter = 2.5
    for i in range(50):
        pkt = CAN(identifier=0x123, data=b"\xDE\xAD\xBE\xEF\x00\x00\x00\x00")
        pkt.time = t_jitter
        packets.append(pkt)
        t_jitter += 0.002 # High frequency

    # SecOC Replay Attack / MAC Failure
    # Message ID 0x300 (Braking). Normal MAC would be valid.
    # We send one with random data at the end (L2 payload).
    # Header=0x300, Data=1234, SecOC_Header=5678, MAC=Random
    secoc_pkt = CAN(identifier=0x300, data=b"\x12\x34\x56\x78\xAA\xBB\xCC\xDD")
    secoc_pkt.time = 3.0
    packets.append(secoc_pkt)

    # Sort by time just in case
    packets.sort(key=lambda x: x.time)

    # Write PCAP
    wrpcap(output_path, packets)
    print(f"Successfully generated {len(packets)} frames.")

if __name__ == "__main__":
    script_dir = os.path.dirname(os.path.abspath(__file__))
    generate_incident_pcap(os.path.join(script_dir, "incident_report_v1.pcap"))
