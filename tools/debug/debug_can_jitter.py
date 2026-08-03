from backend.tools.automotive_pcap.expert_logic import ExpertLogic

logic = ExpertLogic()
# Mock data for 0x100 (PowertrainStatus) which has 10ms cycle
id_100 = 0x100

# First packet
logic.audit_can_timing(1, id_100, 0.000)
# Second packet at 25ms (Violation! 10ms * 1.5 = 15ms threshold)
f = logic.audit_can_timing(2, id_100, 0.025)

if f:
    print(f"Jitter Detected: {f['message']} (Rule: {f.get('rule_id')})")
else:
    print("No Jitter Detected")

# Third packet at 35ms (Should be OK relative to 25ms)
f2 = logic.audit_can_timing(3, id_100, 0.035)
if f2:
    print(f"Regression! Jitter detected at 35ms: {f2['message']}")
else:
    print("Third packet OK (State tracking works)")
