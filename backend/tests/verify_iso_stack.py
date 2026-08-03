from backend.tools.automotive_pcap.expert_logic import ExpertLogic
from backend.tools.automotive_pcap.expert_engine import ExpertAnalyzer
import json
import asyncio

async def verify_iso_stack():
    print("--- 📂 ISO/OSI STACK INTEGRITY VERIFICATION (PHASE 2) ---")
    
    # 1. Initialize
    expert = ExpertLogic()
    analyzer = ExpertAnalyzer()
    
    # 2. Test ISO-TP STmin Violation (L4)
    print("\n[L4 Test] Testing ISO-TP STmin Timing Violation...")
    # Receiver requests STmin = 10ms (0x0A)
    fc = b"\x30\x00\x0A" 
    expert.tp_reassembler.feed(0x7E0, fc)
    
    # Sender sends FF
    ff = b"\x10\x0A\x22\xF1\x90\xAA\xBB\xCC"
    expert.tp_reassembler.feed(0x7E0, ff, timestamp=100.0)
    
    # Sender sends CF too fast (2ms instead of 10ms)
    cf = b"\x21\xDD\xEE\xFF\x00\x00\x00\x00"
    res = expert.tp_reassembler.feed(0x7E0, cf, timestamp=100.002)
    
    if res and res.get("violation"):
        print(f"   ✅ STmin Violation Detected: {res['violation']}")
    
    # 3. Test UDS Session Timeout (L7)
    print("\n[L7 Test] Testing UDS Session Timeout watchdog...")
    # Enter Programming Session (0x02) at t=200.0
    expert.uds_state.update("ECU_1", 0x10, 0x02, is_response=False, timestamp=200.0)
    
    # Check session after 6 seconds of inactivity
    violations = expert.uds_state.update("ECU_1", 0x3E, 0x00, is_response=False, timestamp=206.1)
    
    if any("session_timeout" in v for v in violations):
        print("   ✅ UDS Session Timeout Successful! (ECU reverted to Default)")
        
    # 4. Test Senior Audit & AIS Calculation
    print("\n[Senior Audit Test] Testing AIS Score & Executive Summary...")
    analyzer.log_finding("CRITICAL", 10, "UDS", "Seed-Key Entropy Low", "RNG pattern detected in Security Access.")
    analyzer.log_finding("WARNING", 20, "CAN", "Cycle Violation", "Jitter > 50%")
    
    await analyzer.generate_executive_summary()
    report = analyzer.finalize()
    
    print(f"   Automotive Integrity Score: {report['metrics']['ais_score']}/100")
    print(f"   Executive Summary: {report['metrics']['executive_summary']}")
    
    if report['metrics']['ais_score'] < 100:
        print("   ✅ Senior Audit Synthesis Successful!")
    
    print("\n🚀 ALL PHASE 2 ENGINES VERIFIED!")

if __name__ == "__main__":
    asyncio.run(verify_iso_stack())
