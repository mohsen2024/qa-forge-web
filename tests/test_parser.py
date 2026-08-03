import json
import sys
sys.path.append('c:/Users/heroo/Desktop/New project/qa-forge-web')
from backend.tools.automotive_pcap.pcap_reader import PcapAnalyzer

def run_test():
    res = PcapAnalyzer.analyze_pcap('master_diagnostic_v2.pcap', max_packets=5000)
    summary = {
        "protocols": list(set(p['protocol'] for p in res['packets'])),
        "samples": []
    }
    seen = set()
    for f in res['findings']:
        if f['protocol'] not in seen:
            summary["samples"].append({"protocol": f['protocol'], "severity": f['severity'], "message": f['message']})
            seen.add(f['protocol'])
            
    with open('output_summary.json', 'w') as f:
        json.dump(summary, f, indent=2)

if __name__ == "__main__":
    run_test()
