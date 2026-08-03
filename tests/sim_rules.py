import sys, json
sys.path.insert(0, '.')

with open('backend/knowledge/protocols.json', 'r', encoding='utf-8') as f:
    kb = json.load(f)

active = kb.get('active_rules') or kb.get('sequence_validation', {})

# Show full rules for SOMEIP, PTP, DoIP
target_protos = ['SOMEIP', 'PTP', 'DoIP', 'CAN', 'SecOC']
result = {}
for p in target_protos:
    result[p] = active.get(p, [])

with open('proto_rules_detail.json', 'w') as f:
    json.dump(result, f, indent=2)
print("Done - see proto_rules_detail.json")

# Also simulate what data is sent to evaluate() for each proto
print("\n=== Simulating evaluate() calls ===")
from backend.tools.automotive_pcap.rule_interpreter import AutomotiveRuleInterpreter
interp = AutomotiveRuleInterpreter(kb)

# SOMEIP test
someip_data = {
    'pkt_id': 1,
    'message_id': '0x12340001',
    'message_type': 0,
    'stream_id': 'SOMEIP_SD_192.168.1.10',
    'sub_protocol': 'SOMEIP_SD'
}
someip_findings = interp.evaluate('SOMEIP', someip_data)
print(f"SOMEIP findings: {len(someip_findings)}")
for f in someip_findings:
    print(f"  {f}")

# PTP test
ptp_data = {
    'pkt_id': 2,
    'jitter_us': 20000,
    'message_type': 'SYNC',
    'stream_id': '192.168.1.1'
}
ptp_findings = interp.evaluate('PTP', ptp_data)
print(f"\nPTP findings: {len(ptp_findings)}")
for f in ptp_findings:
    print(f"  {f}")

# DoIP test
doip_data = {
    'pkt_id': 3,
    'payload_type': '0x0005',
    'is_activation': True,
    'operation': 0x0005,
    'stream_id': 'DoIP_192.168.1.10->192.168.1.50',
    'state': 'ACTIVATED'
}
doip_findings = interp.evaluate('DoIP', doip_data)
print(f"\nDoIP findings: {len(doip_findings)}")
for f in doip_findings:
    print(f"  {f}")
