import scapy.all as scapy
from scapy.layers.inet import IP, TCP
import time

def generate_pcap(filename):
    print(f"Generating dummy PCAP: {filename}")
    packets = []
    
    # 1. Normal traffic
    for i in range(5):
        pkt = IP(src="192.168.1.10", dst="192.168.1.20")/TCP(sport=1234, dport=80)/"Normal Data"
        packets.append(pkt)
        
    # 2. Potential DoS (Multiple SYN from same IP)
    for i in range(10):
        pkt = IP(src="10.0.0.5", dst="192.168.1.20")/TCP(sport=core, dport=80, flags="S")
        packets.append(pkt)
        
    # 3. UDS Malformed Security Access (Automotive specific)
    # Using raw bytes for a UDS-like payload that might trigger our rules
    # Service 0x27 (Security Access) with wrong subfunction 0x01
    uds_pkt = IP(src="192.168.1.50", dst="192.168.1.20")/TCP(sport=5000, dport=80)/b"\x02\x27\x01\x00\x00\x00\x00\x00"
    packets.append(uds_pkt)
    
    scapy.wrpcap(filename, packets)
    print("PCAP generated.")

def generate_log(filename):
    print(f"Generating dummy Log: {filename}")
    lines = [
        "2026-03-31 10:00:01 INFO System started successfully.",
        "2026-03-31 10:00:05 DEBUG Connection pool initialized.",
        "2026-03-31 10:00:10 WARN High latency detected on CAN-BUS-0.",
        "2026-03-31 10:00:12 ERROR UDS SecurityAccess denied for ECU_7F (Reason: Invalid Seed).",
        "2026-03-31 10:00:15 INFO Heartbeat received from Telemetry unit.",
        "2026-03-31 10:00:20 CRITICAL Buffer overflow in DoIP stack! Memory corruption suspected.",
        "2026-03-31 10:00:22 INFO Retrying connection..."
    ]
    with open(filename, 'w') as f:
        for line in lines:
            f.write(line + "\n")
    print("Log generated.")

if __name__ == "__main__":
    generate_pcap("test_sample.pcap")
    generate_log("test_sample.log")
