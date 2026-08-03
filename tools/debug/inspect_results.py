import subprocess
import os
import json

targets = {
    "CAN_V001": "CAN Jitter (Periodicity Violation)",
    "SOMEIP_V000": "SOME/IP-SD Flood / High Frequency",
    "DOIP_V001": "Routing Activation Missing Before UDS",
    "UDS_V012": "State/Session Violation",
    "SECOC_V004": "SecOC MAC Failure",
    "PTP_V001": "gPTP Sync Jitter",
    "TCP_V001": "TCP SYN Flood",
    "ETH_V008": "ARP Spoofing"
}

print(f"Running verification...")

try:
    # Run and capture output
    res = subprocess.run(["python", "test_scripts/verify_master_suite.py"], 
                          capture_output=True, text=True, errors="ignore")
    output = res.stdout + res.stderr
    
    print("--- Verification Results ---")
    for tid, desc in targets.items():
        if tid in output and "[PASS]" in output.split(tid)[0].split("\n")[-1] + tid:
             # This is a bit naive but let's check for [PASS] before the ID
             # Better: check if [PASS] {tid} is in the output
             if f"[PASS] {tid}" in output:
                 print(f"[PASS] {tid}: {desc}")
             else:
                 print(f"[FAIL] {tid}: {desc}")
        else:
             print(f"[FAIL] {tid}: {desc}")
             
    print("\nFull Output Fragment (last 20 lines):")
    print("\n".join(output.split("\n")[-20:]))
    
except Exception as e:
    print(f"Error: {e}")
