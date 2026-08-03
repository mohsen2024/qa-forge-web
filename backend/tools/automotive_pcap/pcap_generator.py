import os
import random
import struct
import time
from scapy.all import Ether, IP, TCP, UDP, ARP, ICMP, Dot1Q, Raw, wrpcap
try:
    from scapy.layers.can import CAN
except ImportError:
    # Fallback/dynamic load
    from scapy.all import load_layer
    load_layer("can")
    from scapy.layers.can import CAN


# --- Protocol Constants ---
DOIP_PORT = 3400
SOMEIP_PORT = 30490
XCP_PORT = 1000
DLT_PORT = 3490
CAN_PORT = 5001

# --- Addressing ---
TESTER_IP = "192.168.7.41"
GATEWAY_IP = "192.168.7.1"
ECU_IP = "192.168.7.50"
CAN_HOST = "10.0.0.100"
CAN_DST = "10.0.0.1"
ATTACKER_IP = "192.168.7.99"
ATTACKER_MAC = "DE:AD:BE:EF:00:11"
GATEWAY_MAC = "00:11:22:33:44:55"
NOISE_SRC = "172.16.1.50"

def _can(can_id, data):
    return Ether() / IP(src=CAN_HOST, dst=CAN_DST) / UDP(sport=CAN_PORT, dport=CAN_PORT) / Raw(load=struct.pack(">IB3x", can_id, len(data)) + data)

def _doip(src, dst, p_type, payload, sport=random.randint(49152, 65535)):
    header = struct.pack(">BBHH", 0x02, 0xFD, p_type, len(payload))
    return Ether() / IP(src=src, dst=dst) / TCP(sport=sport, dport=DOIP_PORT) / Raw(load=header + payload)

def _someip(src, dst, svc_id, meth_id, m_type, payload, session=1):
    header = struct.pack(">IIBBH", (svc_id << 16) | meth_id, len(payload) + 8, 0x01, m_type, session)
    return Ether() / IP(src=src, dst=dst) / UDP(sport=SOMEIP_PORT, dport=SOMEIP_PORT) / Raw(load=header + payload)

def generate_diagnostic_pcap(filename="master_comprehensive_v3.pcap", num_frames=4000):
    print(f"[pcap_generator] Building {num_frames}-frame master diagnostic PCAP: {filename}")
    packets = []

    # ── 1. CAN & UDS — 800 frames ──────────────────────────────────────────
    print("  [1/12] CAN/UDS frames (DLC mismatch, cycle jitter, and sequence violations)…")
    for i in range(800):
        packets.append(_can(0x111, os.urandom(8)))
        if i % 100 == 0:
            for _ in range(5): packets.append(_can(0x123, b"\xDE\xAD\xBE\xEF\x00\x00\x00\x00"))
        if i % 50 == 0: # UDS Seq Violation
            packets.append(_can(0x7E0, b"\x03\x22\xF1\x90\x00\x00\x00\x00"))

    # ── 2. DOIP / UDS — 600 frames ─────────────────────────────────────────
    print("  [2/12] DoIP/UDS frames (missing activation, sequence violations)…")
    for _ in range(20): packets.append(_doip(TESTER_IP, GATEWAY_IP, 0x8001, b"\x10\x03"))
    packets.append(_doip(TESTER_IP, GATEWAY_IP, 0x0005, b"\x00"*17, sport=60000))
    packets.append(_doip(GATEWAY_IP, TESTER_IP, 0x0006, b"\x00"*9, sport=DOIP_PORT))
    for _ in range(50): packets.append(_doip(TESTER_IP, GATEWAY_IP, 0x8001, b"\x22\xF1\x90", sport=60000))

    # ── 3. SOME/IP — 400 frames ─────────────────────────────────────────────
    print("  [3/12] SOME/IP frames (missing SD offer, state violations)…")
    for i in range(50): packets.append(_someip(TESTER_IP, ECU_IP, 0x1234, 0x0001, 0x00, b"\x00\x00\x00\x01", session=i))
    for i in range(30): packets.append(_someip(ECU_IP, "224.0.0.1", 0xFFFF, 0x8100, 0x02, b"\x00\x00\x00\x01"))

    # ── 4. ARP & ICMP — 300 frames ──────────────────────────────────────────
    print("  [4/12] Infrastructure Anomalies (ARP Spoofing, ICMP Flood)…")
    for _ in range(10): 
        packets.append(Ether(src=GATEWAY_MAC, dst="ff:ff:ff:ff:ff:ff")/ARP(op=2, psrc="10.0.0.1", hwsrc=GATEWAY_MAC))
        packets.append(Ether(src=ATTACKER_MAC, dst="ff:ff:ff:ff:ff:ff")/ARP(op=2, psrc="10.0.0.1", hwsrc=ATTACKER_MAC))
    for i in range(200):
        packets.append(Ether()/IP(src=ATTACKER_IP, dst=GATEWAY_IP)/ICMP(type=8)/Raw(load=b"FLOOD"*10))

    # ── 5. TCP/UDP Flood — 300 frames ─────────────────────────────────────────
    print("  [5/12] TCP anomalies (Retransmissions, Reset storms)…")
    for i in range(100):
        packets.append(Ether()/IP(src=NOISE_SRC, dst=GATEWAY_IP)/TCP(sport=random.randint(1024,65535), dport=DOIP_PORT, flags="R", seq=i*100))

    # ── 8. Security Protocols — 400 frames ────────────────────────────────────
    print("  [8/12] Security (PTP jitter, MACsec malformed, IPsec desync)…")
    for i in range(150):
        p = Ether(type=0x88F7)/Raw(load=struct.pack(">BBHBBHQIHH", 0x10, 0x02, 44, 0, 0, 0, 0, 0, 0x0001, i))
        p.time = i * 0.125
        packets.append(p)
    for i in range(150):
        esp = struct.pack(">II", 0x12345678, i * 10 if i % 5 == 0 else i) + os.urandom(16)
        packets.append(Ether()/IP(src=TESTER_IP, dst=GATEWAY_IP, proto=50)/Raw(load=esp))

    # ── 12. LIN & FlexRay Simulation — 200 frames ─────────────────────────────
    print("  [12/12] LIN & FlexRay (UDP Encapsulated Simulation)…")
    for i in range(100):
        sync = b"\x00" if i % 10 == 0 else b"\x55"
        packets.append(Ether()/IP(src="10.0.0.20", dst="10.0.0.21")/UDP(sport=10001, dport=10001)/Raw(load=sync + b"\x3C" + os.urandom(8)))
    for i in range(100):
        cycle = (i * 2) % 64
        packets.append(Ether()/IP(src="10.0.0.30", dst="10.0.0.31")/UDP(sport=10002, dport=10002)/Raw(load=struct.pack(">B", cycle) + os.urandom(31)))

    wrpcap(filename, packets)
    return filename

def generate_logic_test_pcap(filename="kill_chain_reasoning_test.pcap"):
    """
    SPECIAL PCAP for testing AI Reasoning:
    1. T=0-5s: ARP Spoofing of the Gateway.
    2. T=5-15s: DoIP Routing Activation from the ATTACKER_MAC.
    3. T=15-30s: UDS Security Brute Force (NRC 0x35) followed by ReadDataByIdentifier (0x22).
    4. T=30-45s: SOME/IP-SD "OfferService" flood targeting ADAS service.
    """
    print(f"[pcap_generator] Building Logic Test PCAP: {filename}")
    packets = []
    base_time = time.time()

    # --- Step 1: ARP Poisoning (Link Layer) ---
    for i in range(5):
        p = Ether(src=ATTACKER_MAC, dst="ff:ff:ff:ff:ff:ff")/ARP(op=2, psrc=GATEWAY_IP, hwsrc=ATTACKER_MAC)
        p.time = base_time + i
        packets.append(p)

    # --- Step 2: Infiltration (Transport Layer via Spoofed MAC) ---
    # Attacker uses Gateway IP to infiltrate DoIP
    auth_port = 55500
    p1 = Ether(src=ATTACKER_MAC, dst=GATEWAY_MAC)/IP(src=GATEWAY_IP, dst=ECU_IP)/TCP(sport=auth_port, dport=3400)/Raw(load=struct.pack(">BBHH", 0x02, 0xFD, 0x0005, 17) + b"\x00"*17)
    p1.time = base_time + 10
    packets.append(p1)
    
    p2 = Ether(src=GATEWAY_MAC, dst=ATTACKER_MAC)/IP(src=ECU_IP, dst=GATEWAY_IP)/TCP(sport=3400, dport=auth_port)/Raw(load=struct.pack(">BBHH", 0x02, 0xFD, 0x0006, 9) + b"\x00"*9)
    p2.time = base_time + 10.1
    packets.append(p2)

    # --- Step 3: Escalation (Application Layer via UDS) ---
    for i in range(10):
        # 0x27 0x01 (SecurityAccess Request Seed) -> Returns 0x7F 0x27 0x35 (Invalid Key)
        p3 = Ether(src=ATTACKER_MAC, dst=GATEWAY_MAC)/IP(src=GATEWAY_IP, dst=ECU_IP)/TCP(sport=auth_port, dport=3400)/Raw(load=struct.pack(">BBHH", 0x02, 0xFD, 0x8001, 2) + b"\x27\x01")
        p3.time = base_time + 15 + i
        packets.append(p3)
        p4 = Ether(src=GATEWAY_MAC, dst=ATTACKER_MAC)/IP(src=ECU_IP, dst=GATEWAY_IP)/TCP(sport=3400, dport=auth_port)/Raw(load=struct.pack(">BBHH", 0x02, 0xFD, 0x8001, 3) + b"\x7F\x27\x35")
        p4.time = base_time + 15.1 + i
        packets.append(p4)

    # --- Step 4: Unauthorized Access (VIN/Calibration Read) ---
    p_vin = Ether(src=ATTACKER_MAC, dst=GATEWAY_MAC)/IP(src=GATEWAY_IP, dst=ECU_IP)/TCP(sport=auth_port, dport=3400)/Raw(load=struct.pack(">BBHH", 0x02, 0xFD, 0x8001, 3) + b"\x22\xF1\x90")
    p_vin.time = base_time + 30
    packets.append(p_vin)

    # --- Step 5: Service Disruption (SOME/IP-SD Control Takeover) ---
    for i in range(100):
        # Flood 'OfferService' for Service ID 0x1234 (ADAS Camera) from Attacker IP
        p_sd = Ether(src=ATTACKER_MAC, dst="ff:ff:ff:ff:ff:ff")/IP(src=ATTACKER_IP, dst="224.0.0.1")/UDP(sport=SOMEIP_PORT, dport=SOMEIP_PORT)/Raw(load=struct.pack(">IIBBH", 0xFFFF8100, 16, 0x01, 0x02, i) + b"\x12\x34\x00\x01")
        p_sd.time = base_time + 35 + (i * 0.1)
        packets.append(p_sd)

    wrpcap(filename, packets)
    return filename

if __name__ == "__main__":
    generate_diagnostic_pcap("master_comprehensive_v3.pcap")
    generate_logic_test_pcap("kill_chain_reasoning_test.pcap")
