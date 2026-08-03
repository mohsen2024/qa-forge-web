import os
from scapy.all import Ether, IP, TCP, UDP, Raw, wrpcap, Packet
import struct
import time

def ensure_dir(path):
    if not os.path.exists(path):
        os.makedirs(path)

# Custom CAN/CANFD if needed for scapy
# For simplicity, we use binary packing for most headers to ensure deterministic test data

def generate_can_fd_packets(path, frames=10):
    """Generate mixed CAN and CAN-FD packets using the native Scapy CAN layer."""
    # Try to import the Scapy CAN layer; create deterministic raw bytes as fallback.
    try:
        from scapy.contrib.automotive.can import CAN as ScapyCAN
        _use_scapy_can = True
    except ImportError:
        _use_scapy_can = False

    pkts = []
    for i in range(frames):
        can_id = 0x123 if (i % 5 == 0) else 0x456
        # Classic CAN: 8-byte payload.  CAN-FD: 64-byte payload (BRS set).
        is_fd = (i % 5 != 0)
        payload = (b"\xaa" * 8) if not is_fd else (b"\xcc" * 64)  # 0xCC = ISO 15765-2 padding
        dlc = len(payload)

        if _use_scapy_can:
            p = Ether() / ScapyCAN(identifier=can_id, length=dlc, data=payload)
            if is_fd:
                # Mark as CAN-FD via flags field if available
                try:
                    p[ScapyCAN].flags = 0x04  # BRS bit
                except Exception:
                    pass
        else:
            # Fallback: raw CAN-over-socket frame (socketcan format: 4B ID, 1B DLC, 8B data)
            frame = struct.pack(">IB", can_id, dlc) + payload[:8]
            p = Ether() / Raw(load=frame)

        p.time = 1000.0 + (i * 0.001)
        pkts.append(p)

    wrpcap(path, pkts)
    print(f"Generated CAN/CANFD test: {path}")

def generate_someip_sd_anomaly(path):
    """Generate SOME/IP Service Discovery Offer/Subscribe sequence"""
    pkts = []
    # Offer Service (0x01)
    offer = b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x47\x01\x00\x00\x00" # Simplified
    p1 = Ether() / IP(src="192.168.1.10", dst="224.0.0.1") / UDP(sport=30490, dport=30490) / Raw(load=offer)
    p1.time = 1000.0
    
    # Subscribe (0x06)
    subscribe = b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x47\x06\x00\x00\x00"
    p2 = Ether() / IP(src="192.168.1.20", dst="192.168.1.10") / UDP(sport=30490, dport=30490) / Raw(load=subscribe)
    p2.time = 1000.1
    
    wrpcap(path, [p1, p2])
    print(f"Generated SOME/IP-SD: {path}")

def generate_ptp_sync_followup(path, jitter_ms=10):
    """Generate PTP Sync and Follow_Up with timing violation"""
    pkts = []
    # Sync (0x00)
    sync = b"\x00\x02\x00\x2c\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    p1 = Ether() / IP() / UDP(sport=319, dport=319) / Raw(load=sync)
    p1.time = 1000.0
    
    # Follow_Up (0x08)
    # Expected within 5ms per protocols.json (PTP_V002)
    follow_up = b"\x08\x02\x00\x2c\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    p2 = Ether() / IP() / UDP(sport=320, dport=320) / Raw(load=follow_up)
    p2.time = 1000.0 + (jitter_ms / 1000.0)
    
    wrpcap(path, [p1, p2])
    print(f"Generated PTP timing sequence: {path}")

def generate_secoc_sequence(path):
    """Generate SecOC Secured PDU sequence"""
    pkts = []
    # Protected PDU with valid MAC (simulated)
    payload_valid = b"\x11\x22\x33\x44" + b"\x00\x00\x00\x01" + b"\xaa\xbb\xcc\xdd"
    p1 = Ether() / IP() / UDP(sport=13400, dport=13400) / Raw(load=payload_valid)
    p1.time = 1000.0
    
    # Corrupt MAC
    payload_invalid = b"\x11\x22\x33\x44" + b"\x00\x00\x00\x02" + b"\x00\x00\x00\x00"
    p2 = Ether() / IP() / UDP(sport=13400, dport=13400) / Raw(load=payload_invalid)
    p2.time = 1000.1
    
    wrpcap(path, [p1, p2])
    print(f"Generated SecOC sequence: {path}")

if __name__ == "__main__":
    out_dir = "tests/pcaps"
    ensure_dir(out_dir)
    
    generate_can_fd_packets(f"{out_dir}/can_canfd_mixed.pcap")
    generate_someip_sd_anomaly(f"{out_dir}/someip_sd.pcap")
    generate_ptp_sync_followup(f"{out_dir}/ptp_jitter.pcap", jitter_ms=10) # Over 5ms
    generate_secoc_sequence(f"{out_dir}/secoc_audit.pcap")
