import json
from backend.tools.automotive_pcap.pcap_reader import PcapAnalyzer

def verify_ais_and_rules():
    pcap_file = "master_diagnostic_v4_4k.pcap"
    print(f"Analyzing {pcap_file}...")
    
    # Analyze all 4,000 packets
    results = PcapAnalyzer.analyze_pcap(pcap_file, max_packets=4000)
    
    findings = results["findings"]
    metrics = results["expert_metrics"]
    ais = metrics["ais_score"]
    
    print("\n--- AIS Verification ---")
    print(f"Total Packets: {results['summary']['total_packets_parsed']}")
    print(f"Total Findings: {len(findings)}")
    print(f"Automotive Integrity Score (AIS): {ais}")
    
    # Basic AIS check: Should be reasonable (not 0, not necessarily 100)
    # With ~20 findings in 4000 packets, penalty should be small
    if 90 <= ais <= 100:
        print("PASS: AIS Score is in a healthy, normalized range.")
    else:
        print(f"FAIL: AIS Score ({ais}) seems deviated for the given volume.")

    print("\n--- Rule Detection Verification ---")
    detected_protos = set(f["protocol"] for f in findings)
    print(f"Protocols with findings: {detected_protos}")
    
    # Expected protocols in our gen_master_v4_4k.py
    expected_protos = ["CAN", "SOMEIP", "DoIP", "UDS", "TCP", "ARP", "PTP"]
    missing = [p for p in expected_protos if not any(p in dp for dp in detected_protos)]
    
    if not missing:
        print("PASS: All anomalous protocols correctly audited.")
    else:
        print(f"FAIL: Missing findings for protocols: {missing}")

    print("\n--- Hex Highlight Metadata Check ---")
    offset_count = len([f for f in findings if f.get("offset", -1) != -1])
    print(f"Findings with valid offsets: {offset_count}/{len(findings)}")
    
    if offset_count > 0:
        print("PASS: Field-level offsets successfully injected for highlighting.")
    else:
        print("FAIL: No offsets detected in findings.")

    # Save summary for review
    with open("verify_results.json", "w") as f:
        json.dump({
            "ais": ais,
            "total_packets": results['summary']['total_packets_parsed'],
            "findings_count": len(findings),
            "detected_protocols": list(detected_protos),
            "sample_finding": findings[0] if findings else None
        }, f, indent=2)

if __name__ == "__main__":
    verify_ais_and_rules()
