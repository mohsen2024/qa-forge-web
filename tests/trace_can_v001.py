import os
import sys
import json
from scapy.layers.can import CAN
from scapy.all import rdpcap
from backend.tools.automotive_pcap.expert_engine import ExpertAnalyzer

# Load KB
kb_path = "backend/knowledge/protocols.json"
kb = json.load(open(kb_path, encoding='utf-8'))
engine = ExpertAnalyzer()

pcap_path = "tests/master_diagnostic_v4_4k.pcap"
packets = rdpcap(pcap_path)

print(f"Tracing CAN_V001 for {len(packets)} packets...")
for i, pkt in enumerate(packets):
    if pkt.haslayer(CAN) and pkt[CAN].identifier == 0x100:
        pkt_id = i + 1
        can_id = pkt[CAN].identifier
        timestamp = float(pkt.time)
        dlc = len(pkt[CAN].data)
        
        # print(f"DEBUG PKT {pkt_id}: can_id={can_id} timestamp={timestamp}")
        findings = engine.audit_can_timing(pkt_id, can_id, timestamp, dlc=dlc)
        if findings:
            for f in findings:
                if f.get("rule_id") == "CAN_V001":
                    print(f"BINGO! CAN_V001 at pkt {pkt_id} message: {f.get('message')}")
