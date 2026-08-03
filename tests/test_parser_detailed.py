import json
import sys
import os
sys.path.append('c:/Users/heroo/Desktop/New project/qa-forge-web')
from backend.tools.automotive_pcap.pcap_reader import PcapAnalyzer
from backend.tools.automotive_pcap.pcap_generator import generate_diagnostic_pcap

def run_test():
    filename = "master_diagnostic_v3.pcap"
    print(f"Generating exhaustive PCAP: {filename}")
    generate_diagnostic_pcap(filename)
    
    print(f"Analyzing {filename}...")
    res = PcapAnalyzer.analyze_pcap(filename, max_packets=5000)
    
    # 1. Protocols Found
    found_protos = set(p['protocol'] for p in res['packets'])
    print(f"\nProtocols Found in Traffic: {', '.join(found_protos)}")
    
    # 2. Rules Triggered
    rule_counts = {}
    for f in res['findings']:
        rid = f.get('rule_id', 'MANUAL_AUDIT')
        rule_counts[rid] = rule_counts.get(rid, 0) + 1
        
    print("\nRules Triggered (Count):")
    for rid, count in sorted(rule_counts.items()):
        # Find the first message as sample
        msg = next(f['message'] for f in res['findings'] if f.get('rule_id', 'MANUAL_AUDIT') == rid)
        print(f" - {rid:15} | {count:3} occurrences | {msg}")

    # 3. AIS Summary
    print(f"\nFinal Summary Stats:")
    print(json.dumps(res['summary'], indent=2))
    
    # Save results to a file for review
    with def_dump(filename, res):
        with open('test_results_detailed.json', 'w') as f:
            json.dump({
                "protocols": list(found_protos),
                "rule_hits": rule_counts,
                "summary": res['summary']
            }, f, indent=2)

def def_dump(name, obj):
    # Dummy wrapper to avoid complexity
    import contextlib
    return contextlib.nullcontext()

if __name__ == "__main__":
    run_test()
