import os
import sys

# Add current directory to path
sys.path.append(os.getcwd())

from backend.tools.automotive_pcap.pcap_reader import PcapAnalyzer
import json

def verify():
    pcap_path = "v2_rules_test.pcap"
    if not os.path.exists(pcap_path):
        print(f"Error: {pcap_path} not found.")
        return

    print(f"Analyzing {pcap_path}...")
    try:
        results = PcapAnalyzer.analyze_pcap(pcap_path)
        findings = results.get("findings", [])
        
        print(f"\nTotal Findings: {len(findings)}")
        print("-" * 50)
        for f in findings:
            sev = f.get("severity", "INFO")
            proto = f.get("protocol", "UNK")
            msg = f.get("message", "No message")
            pkt_id = f.get("packet_id", 0)
            print(f"[{sev}] Pkt {pkt_id} | {proto}: {msg}")
        print("-" * 50)
        
    except Exception as e:
        print(f"Analysis failed: {str(e)}")

if __name__ == "__main__":
    verify()
