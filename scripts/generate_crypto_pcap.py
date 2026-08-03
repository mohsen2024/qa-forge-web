import time
from scapy.all import Ether, IP, TCP, UDP, Raw, wrpcap

def generate_pcap():
    packets = []
    
    # 1. Normal TCP traffic to start
    p1 = Ether(src="00:11:22:33:44:55", dst="aa:bb:cc:dd:ee:ff") / IP(src="192.168.1.10", dst="10.0.0.99") / TCP(sport=12345, dport=80, flags="S", seq=1000)
    p2 = Ether(src="aa:bb:cc:dd:ee:ff", dst="00:11:22:33:44:55") / IP(src="10.0.0.99", dst="192.168.1.10") / TCP(sport=80, dport=12345, flags="SA", seq=2000, ack=1001)
    
    p1.time = time.time()
    p2.time = p1.time + 0.05
    packets.extend([p1, p2])

    # 2. ISAKMP Handshake Stall (Retry Storm)
    # Port 500 UDP, payload needs to simulate an IKE_SA_INIT (Exchange Type = 34)
    # ISAKMP format: 
    # [8 bytes Initiator SPI] [8 bytes Responder SPI] [1 byte Next Payload] 
    # [1 byte Mj/Mn Ver] [1 byte Exchange Type] [1 byte Flags] [4 bytes Message ID] [4 bytes Length]
    
    # IKE_SA_INIT (Exchange Type 34)
    init_payload = b"\x11\x22\x33\x44\x55\x66\x77\x88" # Initiator SPI
    init_payload += b"\x00\x00\x00\x00\x00\x00\x00\x00" # Responder SPI (0 for init)
    init_payload += b"\x21" # Next Payload (SA)
    init_payload += b"\x20" # Version (IKEv2)
    init_payload += b"\x22" # Exchange Type (34 = IKE_SA_INIT)
    init_payload += b"\x08" # Flags (Initiator)
    init_payload += b"\x00\x00\x00\x00" # Message ID
    init_payload += b"\x00\x00\x00\x1c" # Length (28 bytes)
    
    # Send 6 INIT packets (to trigger the >5 threshold in expert_logic.py)
    base_time = p2.time + 1.0
    for i in range(6):
        ike_pkt = Ether(src="00:11:22:33:44:55", dst="aa:bb:cc:dd:ee:ff") / IP(src="192.168.1.10", dst="10.0.0.99") / UDP(sport=500, dport=500) / Raw(load=init_payload)
        ike_pkt.time = base_time + (i * 0.5)
        packets.append(ike_pkt)

    # 3. PTP Sync Jitter Anomaly
    # Send PTP syncs (UDP 319) with bad jitter
    ptp_time = base_time + 4.0
    for j in range(3):
        # first two are normal 125ms apart
        ptp_pkt = Ether() / IP(src="10.0.0.100", dst="224.0.1.129") / UDP(sport=319, dport=319) / Raw(load=b"PTP_SYNC")
        ptp_pkt.time = ptp_time + (j * 0.125)
        packets.append(ptp_pkt)
    
    # Send a highly jittered PTP sync (500us is threshold, let's delay by 10ms = 10000us)
    ptp_anom = Ether() / IP(src="10.0.0.100", dst="224.0.1.129") / UDP(sport=319, dport=319) / Raw(load=b"PTP_SYNC")
    # Expected next was ptp_time + 0.375, we send it at 0.375 + 0.010
    ptp_anom.time = ptp_time + 0.375 + 0.010
    packets.append(ptp_anom)

    # 4. MACsec Missing SecTAG
    # EtherType 0x88E5 means MACsec, but here we just simulate the text trigger for demonstration
    # expert_logic.py legacy fallback looks for text keywords in `info`.
    mac_pkt = Ether(type=0x88E5) / Raw(load=b"FAKE_MACSEC_PAYLOAD") 
    mac_pkt.time = ptp_anom.time + 1.0
    packets.append(mac_pkt)

    # Need a MACsec anomaly so it hits "missing_sectag"
    # Wait, the rule says "MACsec missing SecTAG" -> we can just inject an info field 
    # Or rely on ISAKMP and PTP to trigger the new AI engine since we strictly implemented those.
    
    filename = "master_crypto_ptp_audit.pcap"
    wrpcap(filename, packets)
    print(f"Generated synthetic cryptographic/PTP PCAP at: {filename}")

if __name__ == "__main__":
    generate_pcap()
