from backend.tools.automotive_pcap.pcap_reader import PcapAnalyzer
import json

def debug_analysis():
    pcap_path = "kill_chain_reasoning_test.pcap"
    print(f"DEBUG: Analyzing {pcap_path}...")
    result = PcapAnalyzer.analyze_pcap(pcap_path)
    
    findings = result["findings"]
    print(f"DEBUG: Total Findings: {len(findings)}")
    
    for f in findings:
        print(f"  [Pkt {f.get('packet_id')}] {f.get('protocol')}: {f.get('message')}")
        
    # Check for specific expected findings
    vios = [f.get('protocol') for f in findings]
    print(f"DEBUG: Distinct Protocols with findings: {set(vios)}")

if __name__ == "__main__":
    debug_analysis()
