import os
import sys
import json
from backend.tools.automotive_pcap.expert_logic import ExpertLogic

# Load KB
kb_path = "backend/knowledge/protocols.json"
kb = json.load(open(kb_path, encoding='utf-8'))
logic = ExpertLogic()

id_hex = "0x100"
timestamp = 1.002
dlc = 8
pkt_id = 1

# First packet (Sets baseline)
logic.audit_can_timing(pkt_id, 0x100, 1.0, dlc=dlc)
print(f"Timestamp for 0x100 set to 1.0")

# Second packet (Jitter 2ms)
findings = logic.audit_can_timing(pkt_id + 1, 0x100, 1.002, dlc=dlc)
print(f"Second packet findings: {len(findings)}")
for f in findings:
    print(f"Finding: {f.get('rule_id')} - {f.get('message')}")

if not findings:
    # Deep dive into rule_engine
    data = {
        "pkt_id": pkt_id + 1,
        "dlc": dlc,
        "stream_id": id_hex,
        "timestamp": 1.002,
        "expected_ms": 10.0,
        "cycle_time_ms": 2.0,
        "actual_ms": 2.0
    }
    print(f"Manual evaluate with data: {data}")
    raw_findings = logic.rule_engine.evaluate("CAN", data, timestamp=1.002)
    print(f"Manual findings: {len(raw_findings)}")
    for f in raw_findings:
        print(f"Manual Finding: {f.get('rule_id')}")
