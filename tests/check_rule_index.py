"""Check rule_index keys and identify protocol mapping issues."""
import sys, os
sys.path.insert(0, os.path.abspath('.'))

from backend.tools.automotive_pcap.expert_logic import ExpertLogic

logic = ExpertLogic()
ri = logic.rule_engine.rule_index

print("=== Rule Index Protocol Keys ===")
for k in sorted(ri.keys()):
    ids = [r.get("id","?") for r in ri[k][:3]]
    print(f"  {k!r}: {len(ri[k])} rules  e.g. {ids}")

print()
print("=== Key checks ===")
for k in ["ETH","ETHERNET","SECOC","MACSEC","DOIP","DoIP","PTP","FLEXRAY","FR","TSN","ISAKMP","IKE","IPSEC","ISO_TP","TP","LIN","CAN_FD","CANFD","SOMEIP","SOME/IP"]:
    print(f"  {k}: {len(ri.get(k, []))} rules")
