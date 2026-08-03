import os
import json
import sys

# Add project root to path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from backend.tools.automotive_pcap.pcap_reader import PcapAnalyzer

def run_tests():
    pcap_dir = "tests/pcaps"
    scenario_file = "tests/test_scenarios.json"
    
    if not os.path.exists(pcap_dir):
        print(f"Error: PCAP directory {pcap_dir} not found.")
        return

    with open(scenario_file, "r") as f:
        scenarios = json.load(f)

    results = {
        "passed": 0,
        "failed": 0,
        "details": []
    }

    pcaps = [f for f in os.listdir(pcap_dir) if f.endswith(".pcap")]
    pcaps.sort()

    print(f"Starting Coverage Tests on {len(pcaps)} PCAPs...")
    print("-" * 60)

    for pcap_file in pcaps:
        parts = pcap_file.replace(".pcap", "").split("_", 1)
        if len(parts) < 2: continue
        
        expected_type = parts[0] # PASS or FAIL
        rule_id = parts[1]
        pcap_path = os.path.join(pcap_dir, pcap_file)
        
        # Extract metadata
        meta = {"_protocol": "GLOBAL"}
        if rule_id in scenarios:
            rule_data = scenarios[rule_id]
            meta["_protocol"] = rule_data.get("protocol", "GLOBAL").upper()
            if meta["_protocol"] == "CAN-FD": meta["_protocol"] = "CAN_FD"
            for s in rule_data.get("scenarios", []):
                if s.get("type") == expected_type:
                    for k, v in s.items():
                        if k not in ["type", "description"]:
                            meta[f"_{k}"] = v
                            if k == "intervals_ms" and v:
                                meta["_expected_ms"] = float(v[0])
                            if k == "dlc":
                                meta["_expected_dlc"] = v
                            if k in ("payload", "payloads"):
                                meta["_payload"] = bytes.fromhex(v[0] if isinstance(v, list) else v[:16]) # trunc if too long
                    
                    if meta["_protocol"] == "CAN_FD":
                        meta["_is_fd"] = True
                        meta["_brs"] = s.get("brs", 1)
        
        try:
            analysis = PcapAnalyzer.analyze_pcap(pcap_path, metadata=meta)
            findings = analysis.get("findings", [])
            triggered_rules = [f.get("rule_id") for f in findings]
            
            # For FAIL tests, the expected rule must be present
            # For PASS tests, the expected rule must NOT be present (and ideally no other critical/error findings)
            
            success = False
            message = ""
            
            if expected_type == "FAIL":
                if rule_id in triggered_rules:
                    success = True
                    message = f"Rule {rule_id} detected as expected."
                else:
                    success = False
                    message = f"Rule {rule_id} NOT detected in FAIL scenario! Found: {triggered_rules}"
            else: # PASS
                if rule_id not in triggered_rules:
                    success = True
                    message = f"Rule {rule_id} correctly ignored in PASS scenario."
                else:
                    success = False
                    message = f"Rule {rule_id} WRONGLY detected in PASS scenario!"

            status = "PASS" if success else "FAIL"
            print(f"[{status}] {pcap_file}: {message}")
            
            results["details"].append({
                "pcap": pcap_file,
                "rule_id": rule_id,
                "expected_type": expected_type,
                "status": status,
                "message": message,
                "triggered_rules": triggered_rules
            })
            
            if success:
                results["passed"] += 1
            else:
                results["failed"] += 1
                
        except Exception as e:
            print(f"[ERROR] {pcap_file}: {str(e)}")
            results["failed"] += 1
            results["details"].append({
                "pcap": pcap_file,
                "status": "ERROR",
                "message": str(e)
            })

    print("-" * 60)
    print(f"Test Summary: {results['passed']} Passed, {results['failed']} Failed")
    
    with open("tests/coverage_report.json", "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    print("Report saved to tests/coverage_report.json")

if __name__ == "__main__":
    run_tests()
