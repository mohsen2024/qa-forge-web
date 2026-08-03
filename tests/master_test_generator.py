import struct
import os
import time

def ensure_dir(path):
    if not os.path.exists(path):
        os.makedirs(path)

def write_pcap(path, packets):
    """Write packets to a PCAP file using binary format."""
    # Global Header (24 bytes)
    global_hdr = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1) # 1 = Ethernet
    with open(path, "wb") as f:
        f.write(global_hdr)
        for ts, data in packets:
            ts_sec = int(ts)
            ts_usec = int((ts - ts_sec) * 1000000)
            pkt_hdr = struct.pack("<IIII", ts_sec, ts_usec, len(data), len(data))
            f.write(pkt_hdr)
            f.write(data)

def build_ether_ip_udp(src_ip, dst_ip, sport, dport, payload):
    """Build a basic Ethernet/IP/UDP binary packet."""
    eth = b"\x66\x77\x88\x99\xAA\xBB" + b"\x00\x11\x22\x33\x44\x55" + b"\x08\x00"
    ip_len = 20 + 8 + len(payload)
    src_bytes = bytes(map(int, src_ip.split(".")))
    dst_bytes = bytes(map(int, dst_ip.split(".")))
    ip = struct.pack(">BBHHHBBH", 0x45, 0, ip_len, 0x1234, 0, 64, 17, 0)
    ip = ip[:12] + src_bytes + dst_bytes
    udp_len = 8 + len(payload)
    udp = struct.pack(">HHHH", sport, dport, udp_len, 0)
    return eth + ip + udp + payload

def generate_full_pcap(path):
    pkts = []
    t = time.time()
    
    # 1. CAN & CANFD (Encapsulated)
    # CAN: [ID 4][DLC 1][BRS 0][Res 2]
    hdr_can = struct.pack(">IBB", 0x111, 16, 0x00) + b"\x00\x00"
    pkts.append((t, build_ether_ip_udp("192.168.1.10", "192.168.1.50", 13400, 13400, hdr_can + b"\xaa"*16)))
    
    # CANFD: [ID 4][DLC 1][BRS 1][Res 2]
    hdr_canfd = struct.pack(">IBB", 0x222, 16, 0x01) + b"\x00\x00"
    pkts.append((t + 0.1, build_ether_ip_udp("192.168.1.10", "192.168.1.50", 13400, 13400, hdr_canfd + b"\xbb"*16)))
    
    # 2. DoIP Routing Activation
    doip = b"\x02\xfd\x00\x05\x00\x00\x00\x07\x0e\x00\x00\x00\x00\x00\x00"
    pkts.append((t + 0.2, build_ether_ip_udp("172.31.1.10", "172.31.1.50", 13400, 13400, doip)))
    
    # 3. SOME/IP SD
    someip_sd = b"\x00\x00\x00\x00" + b"\x00\x00" + b"\x00\x00" + b"\x00\x00\x00\x47\x01\x00\x00\x00"
    pkts.append((t + 0.3, build_ether_ip_udp("192.168.1.10", "224.0.0.1", 30490, 30490, someip_sd)))
    
    # 4. PTP Sync/Follow_Up (Jitter 10ms > 5ms limit)
    ptp_sync = b"\x00\x02\x00\x2c\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    pkts.append((t + 0.4, build_ether_ip_udp("192.168.1.1", "192.168.1.2", 319, 319, ptp_sync)))
    pkts.append((t + 0.41, build_ether_ip_udp("192.168.1.1", "192.168.1.2", 320, 320, ptp_sync)))
    
    # 5. SecOC Integrity Violation
    secoc = b"\x11\x22\x33\x44\x55\x66\x77\x88" + b"\x00\x00\x00\x01" + b"\x00\x00\x00\x00"
    pkts.append((t + 0.5, build_ether_ip_udp("192.168.1.10", "192.168.1.50", 13400, 13400, secoc)))
    
    write_pcap(path, pkts)
    print(f"Generated Binary Master Compliance PCAP: {path}")

if __name__ == "__main__":
    out_dir = "tests/pcaps"
    ensure_dir(out_dir)
    generate_full_pcap(f"{out_dir}/master_test_suite.pcap")
