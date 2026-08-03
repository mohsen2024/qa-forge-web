from backend.tools.automotive_pcap.pcap_reader import PcapAnalyzer

def test_logic_scenario():
    print("=== Analyzing Kill-Chain Logic Scenario ===")
    results = PcapAnalyzer.analyze_pcap("kill_chain_reasoning_test.pcap")

    
    findings = results["findings"]
    print(f"Total Findings Detected: {len(findings)}")
    
    # Sort findings by packet ID
    findings.sort(key=lambda x: x.get("packet_id", 0))

    
    for f in findings:
        pkt_id = f.get("packet_id", 0)
        proto = f.get("protocol", "Unknown")
        msg = f.get("message", "No message")
        rc = f.get("root_cause", "No root cause")
        print(f"[{pkt_id}] {proto}: {msg}")
        print(f"    -> {rc}")

if __name__ == "__main__":
    test_logic_scenario()
