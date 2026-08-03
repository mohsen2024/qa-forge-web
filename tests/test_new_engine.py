import sys
import os

# Add current directory to path
sys.path.append(os.getcwd())

import logging
logging.basicConfig(level=logging.INFO)

from backend.tools.automotive_pcap.pcap_reader import PcapAnalyzer
import json

def test_engine():
    pcap_path = "master_crypto_ptp_audit.pcap"
    if not os.path.exists(pcap_path):
        print(f"ERROR: {pcap_path} not found.")
        return

    print(f"Analyzing {pcap_path}...")
    
    try:
        results = PcapAnalyzer.analyze_pcap(pcap_path)
        findings = results.get("findings", [])
        
        print(f"\nTotal Findings: {len(findings)}")
        
        found_ptp = False
        found_isakmp = False
        
        for f in findings:
            print(f"[{f.get('severity', 'INFO')}] {f.get('protocol', 'UNK')}: {f.get('message', 'No msg')}")
            if "PTP" in str(f.get('protocol')) and "Jitter" in str(f.get('message')):
                found_ptp = True
            if "ISAKMP" in str(f.get('protocol')) and "Storm" in str(f.get('message')):
                found_isakmp = True
                
        if found_ptp and found_isakmp:
            print("\nSUCCESS: Rule Engine correctly identified anomalies via centralized JSON rules.")
        else:
            print("\nFAILURE: Some expected rules were not triggered.")
            if not found_ptp: print("- Missing PTP Jitter")
            if not found_isakmp: print("- Missing ISAKMP Storm")
            
    except Exception as e:
        print(f"ERROR during analysis: {str(e)}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    test_engine()
