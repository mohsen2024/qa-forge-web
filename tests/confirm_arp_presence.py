from scapy.all import rdpcap, ARP, Ether
import os

pcap_path = "master_diagnostic_v4_4k.pcap"
if not os.path.exists(pcap_path):
    print(f"Error: {pcap_path} missing")
    exit(1)

packets = rdpcap(pcap_path)
print(f"Total packets in binary: {len(packets)}")

arp_packets = [p for p in packets if p.haslayer(ARP)]
print(f"ARP layers found: {len(arp_packets)}")

for i, pkt in enumerate(arp_packets):
    arp = pkt[ARP]
    print(f"ARP {i}: psrc={arp.psrc}, hwsrc={arp.hwsrc}, op={arp.op}")

# Also check for Ether layers
ether_packets = [p for p in packets if p.haslayer(Ether)]
print(f"Ether layers found: {len(ether_packets)}")
