import os
import sys
import json
from scapy.all import rdpcap, IP, UDP, Raw
from backend.tools.automotive_pcap.expert_engine import ExpertAnalyzer

# Load KB
kb_path = "backend/knowledge/protocols.json"
with open(kb_path, 'r', encoding='utf-8') as f:
    kb_data = json.load(f)
engine = ExpertAnalyzer() # Loads it internally
print(f"KB Protocols in active_rules: {list(kb_data.get('active_rules', {}).keys())}")
someip_rules = kb_data.get('active_rules', {}).get('SOMEIP', [])
print(f"SOMEIP Rules Count: {len(someip_rules)}")
for r in someip_rules:
    print(f"Rule ID: {r.get('id')} Logic: {r.get('logic')} Params: {r.get('params')}")

pcap_path = "tests/incident_report_v1.pcap"
packets = rdpcap(pcap_path)

print(f"Tracing SOME/IP-SD for {len(packets)} packets...")
for i, pkt in enumerate(packets):
    if pkt.haslayer(UDP) and pkt[UDP].dport == 30490:
        pkt_id = i + 1
        src_ip = pkt[IP].src
        payload = bytes(pkt[UDP].payload)
        
        # Manually invoke pcap_reader.py logic
        service_id = (payload[4] << 8) | payload[5]
        entry_type = payload[0]
        
        print(f"DEBUG SD: pkt={pkt_id} service=0x{service_id:04X} type={entry_type}")
        
        engine.audit_someip_sd(pkt_id, src_ip, 0, entry_type, metadata={"_service_id": service_id})

print(f"Total findings: {len(engine.findings)}")
for f in engine.findings:
    if f.get("rule_id") == "SOMEIP_V001":
        print(f"BINGO! SOMEIP_V001 at pkt {f['packet_id']}")
