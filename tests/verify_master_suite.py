import os
import sys
import json
import logging
from backend.tools.automotive_pcap.pcap_reader import PcapAnalyzer

# Setup debug logging to see Rule Interpreter traces
logging.basicConfig(level=logging.DEBUG, format='%(levelname)s: %(message)s')
logger = logging.getLogger(__name__)

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--file", help="Path to PCAP file to verify")
    args = parser.parse_args()
    
    script_dir = os.path.dirname(os.path.abspath(__file__))
    pcap_path = args.file if args.file else os.path.join(script_dir, "master_diagnostic_v4_4k.pcap")
    
    targets = {
        "CAN_V001": "CAN Jitter",
        "TCP_V001": "TCP SYN Flood",
        "TCP_V002": "TCP Reset Attack",
        "UDS_V013": "NRC 0x24: Request Sequence Error",
        "UDS_V014": "NRC 0x22: Conditions Not Correct",
        "UDS_V015": "NRC 0x33: Security Access Denied",
        "DOIP_V003": "Reserved Byte Violation",
        "ETH_V008": "ARP Spoofing",
        "SECOC_V004": "SecOC MAC Failure"
    }
    
    if "incident_report_v1.pcap" in pcap_path:
        # Specialized targets for the incident report
        print(f"\n--- Analyzing EXPERT INCIDENT: {pcap_path} ---")
    else:
        print(f"\n--- Analyzing MASTER SUITE: {pcap_path} ---")

    result = PcapAnalyzer.analyze_pcap(pcap_path)
    findings = result.get("findings", [])
    found_ids = [f.get("rule_id") for f in findings]
    
    passed = 0
    relevant_targets = targets if "incident" not in pcap_path else {k:v for k,v in targets.items() if k not in ["ETH_V008", "TCP_V001"]}
    # Add SOME/IP SD if in incident
    if "incident" in pcap_path:
        relevant_targets["SOMEIP_V001"] = "Unauthorized Service Offer"

    for rid, desc in relevant_targets.items():
        if rid in found_ids:
            print(f"[PASS] {rid}: {desc}")
            passed += 1
        else:
            matches = [f for f in findings if desc.lower() in f.get("message", "").lower()]
            if matches:
                print(f"[PASS] {rid} (Matched by msg): {desc}")
                passed += 1
            else:
                print(f"[FAIL] {rid}: {desc}")

    print(f"\nFinal Score: {passed}/{len(relevant_targets)} Detected.")
    sys.exit(0 if passed > 0 else 1)
