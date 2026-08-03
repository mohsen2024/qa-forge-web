"""
Deep debug specific failing rules — check exactly why they don't trigger.
"""
import json, sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
from backend.tools.automotive_pcap.rule_interpreter import AutomotiveRuleInterpreter

d  = json.load(open("backend/knowledge/protocols.json"))
kb = d
interp = AutomotiveRuleInterpreter(kb)
reg = d["rule_registry"]

def check(proto, rid, packets, timestamps=None):
    interp.states = {}; interp.counters = {}
    rule = next((r for r in reg.get(proto,[]) if r["id"]==rid), None)
    if not rule:
        print(f"  [NOTFOUND] {rid}")
        return
    print(f"\n[{proto}] {rid}  logic={rule.get('logic')}  params={rule.get('params',{})}")
    for i, pkt in enumerate(packets):
        ts = (timestamps[i] if timestamps else 10.0 + i)
        findings = interp.evaluate(proto, pkt, timestamp=ts)
        hits = [f for f in findings if f.get("rule_id")==rid]
        print(f"  pkt{i}: found={bool(hits)}  findings={[f['rule_id'] for f in findings]}")
    if not hits:
        # Check rule_index
        cats = set([proto.upper(), "GLOBAL"])
        if proto.upper()=="CAN_FD": cats.add("CANFD")
        if proto.upper()=="FLEXRAY": cats.add("FR")
        indexed = []
        for c in cats: indexed += [r["id"] for r in interp.rule_index.get(c,[])]
        print(f"  rule_index has {rid}? {rid in indexed}  (checked cats={cats})")

# --- GLOBAL field_match rules with expected=False ---
check("GLOBAL", "GLOBAL_V022", [{"checksum_valid": False, "pkt_id":1}])
check("GLOBAL", "GLOBAL_V026", [{"icv_valid": False, "pkt_id":1}])
check("GLOBAL", "GLOBAL_V031", [{"ip_checksum_valid": False, "pkt_id":1}])
check("GLOBAL", "GLOBAL_V051", [{"udp_checksum_valid": False, "pkt_id":1}])
check("GLOBAL", "GLOBAL_V053", [{"src_addr_registered": False, "pkt_id":1}])

# --- PTP_V001 (no params.field, has inline 'input' and 'value') ---
check("PTP", "PTP_V001", [{"jitter_us": 999, "actual_ms": 999, "pkt_id":1}])

# --- ETH_ARP_SEQ_001 request_response with numeric ops ---
check("ARP", "ETH_ARP_SEQ_001", [
    {"op": 1, "pkt_id": 1},   # request
    {"op": 2, "pkt_id": 2},   # response (late)
], [1.0, 1.0 + 2.0])  # 2s after request, timeout=1s

# --- TLS_V001 alert_detection ---
check("TLS", "TLS_V001", [{"alert_level": "fatal", "pkt_id":1}])

# --- DOIP_V001 sequence_violation ---
check("DOIP", "DOIP_V001", [
    {"action": "UDS_request", "pkt_id":1}  # no routing_activated before
])

# --- UDS_SEQ_001 state_machine (unusual params structure) ---
check("UDS", "UDS_SEQ_001", [
    {"state": "SECURITY_UNLOCKED", "service": "0x22", "pkt_id":1}
])

# --- ETH_TCP_SEQ_002 sequence_number ---
check("TCP", "ETH_TCP_SEQ_002", [
    {"tcp_seq": 100, "pkt_id":1, "_last_seq": 5},
    {"tcp_seq": 200, "pkt_id":2, "_last_seq": 100},
])

# --- CANFD_V001 field_validation with field=brs, expected=consistent_with_data_phase ---
check("CAN_FD", "CANFD_V001", [
    {"brs": False, "is_fd": True, "pkt_id":1}  # brs=False but is_fd=True → violation
])

# --- SOMEIP_V007 timeout ---
rule7 = next((r for r in reg.get("SOMEIP",[]) if r["id"]=="SOMEIP_V007"), None)
print(f"\nSOMEIP_V007 full rule: {json.dumps(rule7, indent=2)}")

# --- ETH_V007 size_validation ---
rulev7 = next((r for r in reg.get("GLOBAL",[]) if r["id"]=="ETH_V007"), None)
print(f"\nETH_V007 full rule: {json.dumps(rulev7, indent=2)}")
check("GLOBAL", "ETH_V007", [{"size": 2000, "length": 2000, "pkt_id":1}])

# --- TSN_V001 timing_validation ---
ruletsn = next((r for r in reg.get("TSN",[]) if r["id"]=="TSN_V001"), None)
print(f"\nTSN_V001 full rule: {json.dumps(ruletsn, indent=2)}")

# --- FR_V001 threshold_comparison ---
rulefr = next((r for r in reg.get("FLEXRAY",[]) if r["id"]=="FR_V001"), None)
print(f"\nFR_V001 full rule: {json.dumps(rulefr, indent=2)}")
check("FLEXRAY", "FR_V001", [{"cycle_diff": 5, "cycle_diff_max": 5, "actual_ms": 5, "pkt_id":1}])
