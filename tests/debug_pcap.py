import sys
from scapy.all import rdpcap, ARP, Ether

pkts = rdpcap("master_diagnostic_v4_4k.pcap")
i = 0
for pkt in pkts:
    i += 1
    if ARP in pkt:
        arp = pkt[ARP]
        print(f"Pkt {i}: ARP op={arp.op}, psrc={arp.psrc}, hwsrc={arp.hwsrc}")
