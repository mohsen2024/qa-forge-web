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
    if not run_command("python tests/master_test_generator.py", "Master PCAP Generation"):
        sys.exit(1)
        
    # 2. Run Pytest Suite
    if not run_command("python -m pytest tests/test_kb_compliance.py", "KB Compliance Verification Suite"):
        sys.exit(1)
        
    print("\n" + "="*40)
    print("KB COVERAGE CHECK: PASSED")
    print("Full Protocol Suite Coverage: OK")
    print("CANFD Specific Detection Fix: OK")
    print("Metadata Integrity (Offsets/Lengths): OK")
    print("="*40)

if __name__ == "__main__":
    main()
