import subprocess
import os

pcap_path = os.path.join("test_scripts", "master_diagnostic_v4_4k.pcap")
print(f"Running verification on {pcap_path}...\n")

try:
    # Set encoding to avoid issues on Windows
    out = subprocess.check_output(["python", "test_scripts/verify_master_suite.py"], 
                                   stderr=subprocess.STDOUT)
    print(out.decode("utf-8", errors="ignore"))
except subprocess.CalledProcessError as e:
    print(e.output.decode("utf-8", errors="ignore"))
except Exception as ex:
    print(f"FAILED TO RUN: {ex}")
