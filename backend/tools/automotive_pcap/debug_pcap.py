import sys
import os
from typing import Dict, Any

# Ensure project root is in path
sys.path.append(os.getcwd())

from backend.tools.automotive_pcap.pcap_reader import PcapAnalyzer

def debug_analysis():
    pcap_path = "master_diagnostic_v2.pcap"
    if not os.path.exists(pcap_path):
        print(f"ERROR: {pcap_path} not found. Run pcap_generator.py first.")
        return

    print(f"--- DEBUGGING ANALYSIS FOR {pcap_path} ---")
    
    # We'll use a small subset to see what's happening
    # BUT wait, the user said null findings for the whole thing.
    result = PcapAnalyzer.analyze_pcap(pcap_path, max_packets=500)
    
    findings = result.get("findings", [])
    packets = result.get("packets", [])
    
    print(f"Packets Read: {len(packets)}")
    print(f"Findings Found: {len(findings)}")
    
    if len(packets) > 0:
        first_pkt = packets[0]
        print(f"First Packet Stack: {first_pkt.get('stack')}")
        print(f"First Packet Protocol: {first_pkt.get('protocol')}")
        print(f"First Packet Auto-Type: {first_pkt.get('auto_type')}")
        
    for f in findings:
        print(f"FINDING: {f['severity']} | {f['protocol']} | {f['message']}")

    if len(findings) == 0:
        print("\n[!] NO FINDINGS DETECTED. Checking Layer detection...")
        # Check if CAN is being detected
        can_pkts = [p for p in packets if "CAN" in p.get("stack", []) or p.get("auto_type") == "CAN"]
        print(f"CAN Packets in subset: {len(can_pkts)}")
        
        doip_pkts = [p for p in packets if p.get("auto_type") == "DoIP"]
        print(f"DoIP Packets in subset: {len(doip_pkts)}")

if __name__ == "__main__":
    debug_analysis()
