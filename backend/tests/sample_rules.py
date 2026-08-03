import json, sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

d = json.load(open("backend/knowledge/protocols.json"))
reg = d["rule_registry"]

samples = [
    ("CAN", "CAN_V003"), ("CAN", "CAN_V004"), ("CAN", "CAN_V005"), ("CAN", "CAN_V006"),
    ("CAN", "CAN_V007"), ("CAN", "CAN_SEQ_001"),
    ("LIN", "LIN_V001"),
    ("GLOBAL", "ETH_V005"), ("GLOBAL", "ETH_V007"), ("GLOBAL", "ETH_V008"),
    ("GLOBAL", "GLOBAL_V021"), ("GLOBAL", "GLOBAL_V022"), ("GLOBAL", "GLOBAL_V051"),
    ("GLOBAL", "GLOBAL_V052"), ("GLOBAL", "GLOBAL_V053"), ("GLOBAL", "GLOBAL_V057"),
    ("ARP", "ARP_V001"), ("ARP", "ETH_ARP_SEQ_001"), ("ARP", "ETH_V011"),
    ("TCP", "TCP_V001"), ("TCP", "TCP_V002"), ("UDP", "ETH_UDP_SEQ_001"),
    ("SOMEIP", "SOMEIP_V001"), ("SOMEIP", "SOMEIP_V004_VER"), ("SOMEIP", "SOMEIP_V005"),
    ("PTP", "PTP_V001"), ("PTP", "PTP_V002"),
    ("UDS", "UDS_V002"), ("UDS", "UDS_V003"), ("UDS", "UDS_V005"), ("UDS", "UDS_SEQ_001"),
    ("ISO_TP", "TP_V001"), ("ISO_TP", "TP_V002"), ("ISO_TP", "TP_SEQ_001"),
    ("DOIP", "DOIP_V001"), ("DOIP", "DOIP_V003"), ("DOIP", "DOIP_V003_LEN"),
    ("CAN_FD", "CANFD_V001"), ("CAN_FD", "CANFD_V003"),
    ("FLEXRAY", "FR_V001"), ("FLEXRAY", "FR_V002"),
    ("MACSEC", "MACSEC_V001"), ("MACSEC", "MACSEC_V002"), ("MACSEC", "MACSEC_V004"),
    ("IPSEC", "IPSEC_V001"), ("IPSEC", "IPSEC_V002"),
    ("TLS", "TLS_V001"), ("TLS", "TLS_V002"),
    ("TSN", "TSN_V001"), ("TSN", "TSN_V002"),
    ("IP", "IP_V002"), ("IP", "IP_V003"),
]

for proto, rid in samples:
    rules = reg.get(proto, [])
    r = next((x for x in rules if x["id"] == rid), None)
    if r:
        ctx = r.get("_require_context") or r.get("params", {}).get("_require_context")
        protos = r.get("protocols")
        print(f"[{proto}] {rid}: logic={r.get('logic')} field={r.get('field')} params={json.dumps(r.get('params',{}))} ctx={ctx} protos={protos}")
    else:
        print(f"[{proto}] {rid}: NOT FOUND IN REGISTRY")
