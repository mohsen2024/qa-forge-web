import sys
import os
import traceback
from backend.tools.automotive_pcap.pcap_reader import PcapAnalyzer

def debug_analysis(pcap_path):
    print(f"--- Debugging Analysis for: {pcap_path} ---")
    try:
        from backend.tools.automotive_pcap.pcap_reader import PcapAnalyzer
        result = PcapAnalyzer.analyze_pcap(pcap_path)
        print("Analysis Successful!")
        print(f"Packets: {len(result['packets'])}")
        print(f"Findings: {len(result.get('findings', []))}")
        for f in result.get('findings', []):
            print(f"Finding: Protocol={f['protocol']}, Offset={f['offset']}, Length={f['length']}, Msg={f['message'][:50]}...")
    except Exception as e:
        print("Analysis FAILED!")
        print(f"Error Type: {type(e).__name__}")
        print(f"Error Message: {str(e)}")
        traceback.print_exc()

if __name__ == "__main__":
    pcap = sys.argv[1] if len(sys.argv) > 1 else "tests/pcaps/master_test_suite.pcap"
    debug_analysis(pcap)
