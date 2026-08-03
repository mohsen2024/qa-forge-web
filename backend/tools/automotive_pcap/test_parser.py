from backend.tools.automotive_pcap.pcap_reader import PcapAnalyzer

def run_test():
    print("Analyzing 4000 packets...")
    res = PcapAnalyzer.analyze_pcap('../../master_diagnostic_v2.pcap', max_packets=5000)
    
    protocols = set(p['protocol'] for p in res['packets'])
    print("\nPROTOCOLS IDENTIFIED:", ", ".join(protocols))
    print("\nFINDINGS SUMMARY:")
    print(json.dumps(res['summary'], indent=2))
    
    print("\n--- SAMPLE FINDINGS ---")
    
    # Let's try to grab one of each protocol finding
    seen_protos = set()
    for f in res['findings']:
        if f['protocol'] not in seen_protos:
            print(f"- [{f['protocol']}] {f['severity']}: {f['message']}")
            seen_protos.add(f['protocol'])

if __name__ == "__main__":
    run_test()
