import json, sys
d = json.load(open("backend/knowledge/protocols.json"))
reg = d["rule_registry"]

ids = [
  ("GLOBAL","GLOBAL_V022"),("GLOBAL","GLOBAL_V024"),("GLOBAL","GLOBAL_V026"),("GLOBAL","GLOBAL_V031"),
  ("GLOBAL","GLOBAL_V051"),("GLOBAL","GLOBAL_V053"),("GLOBAL","GLOBAL_V059"),("GLOBAL","ETH_V010"),
  ("GLOBAL","DOIP_SEQ_001"),("GLOBAL","DOIP_SEQ_002"),
  ("CAN","CAN_V005"),("CAN","CAN_V006"),("CAN","CAN_SEQ_001"),
  ("ARP","ETH_ARP_SEQ_001"),
  ("SOMEIP","SOMEIP_V002"),("SOMEIP","SOMEIP_V007"),("SOMEIP","SOMEIP_V008"),
  ("PTP","PTP_V001"),("PTP","ETH_PTP_SEQ_002"),
  ("UDS","UDS_SEQ_001"),("UDS","UDS_SEQ_002"),("UDS","UDS_V003"),("UDS","UDS_V005"),
  ("UDS","UDS_V008"),("UDS","UDS_V009"),
  ("ISO_TP","TP_V001"),("ISO_TP","TP_V002"),("ISO_TP","TP_V003"),("ISO_TP","TP_SEQ_003"),
  ("CAN_FD","CANFD_V001"),("CAN_FD","CANFD_V003"),("CAN_FD","CANFD_V004"),
  ("FLEXRAY","FR_V001"),("FLEXRAY","FR_V007"),("FLEXRAY","FR_V006"),
  ("DOIP","DOIP_V007"),
  ("SECOC","SECOC_V002"),("SECOC","SECOC_V003"),
  ("MACSEC","MACSEC_V002"),
  ("TLS","TLS_V001"),
]
for proto, rid in ids:
    r = next((x for x in reg.get(proto,[]) if x["id"]==rid), None)
    if r:
        print(f"[{proto}] {rid}: logic={r.get('logic')} field={r.get('field')} params={json.dumps(r.get('params',{}))} protos={r.get('protocols')}")
