"""
Diagnostic test: generates a synthetic PCAP with known anomalies and runs
it through PcapAnalyzer to see what findings are (or aren't) returned.
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

def main():
    try:
        from scapy.all import wrpcap, Ether, IP, TCP, UDP, Raw, Packet, rdpcap
        from scapy.layers.can import CAN
    except ImportError as e:
        print(f"[ERROR] Scapy import failed: {e}")
        return

    os.makedirs("uploads", exist_ok=True)
    test_pcap = "uploads/test_diag.pcap"

    # Build a mix of packets that SHOULD trigger findings
    packets = []

    # 1. TCP packets with retransmission (same seq twice)
    for i in range(3):
        packets.append(
            Ether()/IP(src="192.168.1.1", dst="192.168.1.2")/
            TCP(sport=12345, dport=13400, flags="PA", seq=1000, ack=1)/Raw(b"\x00\x00\x00\x06\x00\x00\x00\x00")
        )

    # 2. DoIP diagnostic BEFORE routing activation
    packets.append(
        Ether()/IP(src="192.168.1.10", dst="192.168.1.2")/
        TCP(sport=55000, dport=13400, flags="PA", seq=100)/
        Raw(b"\x02\xFD\x80\x01\x00\x00\x00\x05\x10\x02\x00\x00\x00")  # 0x8001 = Diagnostic
    )

    # 3. SOME/IP request on port 30490 before any offer
    packets.append(
        Ether()/IP(src="10.0.0.1", dst="10.0.0.255")/
        UDP(sport=30490, dport=30490)/
        Raw(bytes([
            0x01, 0x23, 0x45, 0x67,  # Message ID (SID=0x0123, MID=0x4567)
            0x00, 0x00, 0x00, 0x08,  # Length
            0x00, 0x01,              # Request ID
            0x01, 0xE1,              # Protocol version / Interface version
            0x00,                    # Message type: Request (0x00)
            0x00,                    # Return code: OK
            0x00, 0x00,
        ]))
    )

    # 4. SOME/IP with error return code
    packets.append(
        Ether()/IP(src="10.0.0.2", dst="10.0.0.1")/
        UDP(sport=30490, dport=30490)/
        Raw(bytes([
            0x01, 0x23, 0x45, 0x67,
            0x00, 0x00, 0x00, 0x08,
            0x00, 0x01,
            0x01, 0xE1,
            0x80,                    # Message type: Response (0x80)
            0x0A,                    # Return code: 0x0A = Unknown method
            0x00, 0x00,
        ]))
    )

    wrpcap(test_pcap, packets)
    print(f"[OK] Wrote {len(packets)} test packets to {test_pcap}")

    # Run through analyzer
    from backend.tools.automotive_pcap.pcap_reader import PcapAnalyzer
    result = PcapAnalyzer.analyze_pcap(test_pcap, max_packets=100)

    print(f"\n[RESULT] Total packets parsed: {result['summary']['total_packets_parsed']}")
    print(f"[RESULT] Expert findings      : {result['summary']['expert_findings']}")
    print()

    if result['findings']:
        print("=== FINDINGS ===")
        for f in result['findings']:
            print(f"  [{f['severity']:8}] pkt#{f['packet_id']} | {f['protocol']} | {f['message']}")
    else:
        print("[WARNING] Zero findings returned — engine produced nothing.")

    print("\n=== PACKET LOG ===")
    for p in result['packets']:
        print(f"  #{p['id']:03d} {p['protocol']:12} {p.get('auto_type',''):10} | {p.get('info','')[:80]}")

if __name__ == "__main__":
    main()
