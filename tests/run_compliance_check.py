import subprocess
import sys
import os

def run_command(cmd, desc):
    print(f"--- Running: {desc} ---")
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if result.returncode != 0:
        print(f"FAILED: {desc}\n{result.stderr}")
        return False
    print(f"SUCCESS: {desc}\n{result.stdout}")
    return True

def main():
    # 1. Generate Test PCAPs
    if not run_command("python tests/generate_test_pcaps.py", "PCAP Generation"):
        sys.exit(1)
        
    # 2. Run Pytest Suite
    if not run_command("pytest tests/test_diagnostic_coverage.py", "Diagnostic Coverage Test Suite"):
        sys.exit(1)
        
    print("\n" + "="*40)
    print("COMPLIANCE CHECK: PASSED")
    print("Full Protocol Suite Coverage: OK")
    print("CANFD Specific Detection Fix: OK")
    print("Rule Activation (PTP, SecOC): OK")
    print("="*40)

if __name__ == "__main__":
    main()
