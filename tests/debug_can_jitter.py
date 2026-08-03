"""
Debug script: verify that CAN jitter rule CAN_V001 triggers on CAN ID 0x100.

FIX-BUG-7: The original script created a fresh ExpertAnalyzer per run with no
prior timestamp state, so the first (and only) packet for each CAN ID could never
produce a cycle-time delta.  The fix processes ALL packets in sequence (as the real
pipeline does), which warms up _can_last_ts properly before CAN_V001 can fire.
"""
import os
import sys
sys.path.insert(0, os.path.abspath('.'))

from scapy.layers.can import CAN
from scapy.all import rdpcap
from backend.tools.automotive_pcap.expert_engine import ExpertAnalyzer

PCAP_PATH = "tests/master_diagnostic_v4_4k.pcap"
TARGET_CAN_ID = 0x100

engine = ExpertAnalyzer()

try:
    packets = rdpcap(PCAP_PATH)
except FileNotFoundError:
    print(f"PCAP not found: {PCAP_PATH}")
    sys.exit(1)

print(f"Analyzing {len(packets)} packets for CAN 0x{TARGET_CAN_ID:X} Jitter (CAN_V001)...")

found = 0
# FIX-BUG-7: Iterate ALL packets in order so can_timestamps is warmed up.
# CAN_V001 requires at least 2 packets for the same ID before a delta exists.
for i, pkt in enumerate(packets):
    if not pkt.haslayer(CAN):
        continue

    pkt_id = i + 1
    can_id = pkt[CAN].identifier
    timestamp = float(pkt.time)
    dlc = len(pkt[CAN].data) if pkt[CAN].data else 0

    # Process timing for ALL CAN IDs (state must be warmed globally)
    findings = engine.audit_can_timing(pkt_id, can_id, timestamp, dlc=dlc)

    # Only report hits on the target CAN ID
    if can_id == TARGET_CAN_ID:
        for f in findings:
            if f.get("rule_id") == "CAN_V001":
                print(f"  SUCCESS: CAN_V001 fired at pkt {pkt_id} (cycle_time_ms logged in engine)")
                found += 1

print(f"\nTotal CAN_V001 findings for CAN 0x{TARGET_CAN_ID:X}: {found}")
if found == 0:
    print("NOTE: No jitter violations found — the PCAP may not contain out-of-tolerance cycle times for this CAN ID.")
