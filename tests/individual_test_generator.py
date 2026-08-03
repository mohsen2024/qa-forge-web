import struct
import os
import time
import json

def ensure_dir(path):
    if not os.path.exists(path):
        os.makedirs(path, exist_ok=True)

def write_pcap(path, packets):
    """Write packets to a PCAP file using binary format."""
    # Global Header (24 bytes)
    global_hdr = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1) # 1 = Ethernet
    with open(path, "wb") as f:
        f.write(global_hdr)
        for ts, data in packets:
            ts_sec = int(ts)
            ts_usec = int((ts - ts_sec) * 1000000)
            pkt_hdr = struct.pack("<IIII", ts_sec, ts_usec, len(data), len(data))
            f.write(pkt_hdr)
            f.write(data)

def build_ether_ip_udp(src_ip, dst_ip, sport, dport, payload, metadata=None):
    """Build a basic Ethernet/IP/UDP binary packet."""
    eth = b"\x66\x77\x88\x99\xAA\xBB" + b"\x00\x11\x22\x33\x44\x55" + b"\x08\x00"
    ip_len = 20 + 8 + len(payload)
    src_bytes = bytes(map(int, src_ip.split(".")))
    dst_bytes = bytes(map(int, dst_ip.split(".")))
    ip = struct.pack(">BBHHHBBH", 0x45, 0, ip_len, 0x1234, 0, 64, 17, 0)
    ip = ip[:12] + src_bytes + dst_bytes
    udp_len = 8 + len(payload)
    udp = struct.pack(">HHHH", sport, dport, udp_len, 0)
    return eth + ip + udp + payload

def build_ether_ip_icmp(src_ip, dst_ip, icmp_type, icmp_code=0, payload=b"ping"):
    """Build a real Ethernet/IP/ICMP binary packet (IP proto=1)."""
    eth = b"\x66\x77\x88\x99\xAA\xBB" + b"\x00\x11\x22\x33\x44\x55" + b"\x08\x00"
    icmp_body = struct.pack(">BBHHH", icmp_type, icmp_code, 0, 1, 1) + payload
    ip_len = 20 + len(icmp_body)
    src_bytes = bytes(map(int, src_ip.split(".")))
    dst_bytes = bytes(map(int, dst_ip.split(".")))
    # IP header: version+IHL, DSCP, total_len, ident, flags+frag, TTL, proto=1(ICMP), checksum, src, dst
    ip = struct.pack(">BBHHHBBH", 0x45, 0, ip_len, 0x1235, 0, 64, 1, 0)
    ip = ip[:12] + src_bytes + dst_bytes
    return eth + ip + icmp_body

def build_ether_ip_tcp(src_ip, dst_ip, sport, dport, seq=0, ack=0, flags=0x002, window=65535, payload=b""):
    """Build a real Ethernet/IP/TCP binary packet (IP proto=6)."""
    eth = b"\x66\x77\x88\x99\xAA\xBB" + b"\x00\x11\x22\x33\x44\x55" + b"\x08\x00"
    data_offset = 5  # no options, 20 bytes
    tcp = struct.pack(">HHIIBBHHH", sport, dport, seq, ack, (data_offset << 4), flags, window, 0, 0) + payload
    ip_len = 20 + len(tcp)
    src_bytes = bytes(map(int, src_ip.split(".")))
    dst_bytes = bytes(map(int, dst_ip.split(".")))
    ip = struct.pack(">BBHHHBBH", 0x45, 0, ip_len, 0x1236, 0, 64, 6, 0)
    ip = ip[:12] + src_bytes + dst_bytes
    return eth + ip + tcp

def build_ether_arp(src_ip, dst_ip, src_mac, dst_mac, op=1):
    """Build a real Ethernet/ARP binary packet (EtherType=0x0806)."""
    src_mac_b = bytes.fromhex(src_mac.replace(":", ""))
    dst_mac_b = bytes.fromhex(dst_mac.replace(":", ""))
    eth = dst_mac_b + src_mac_b + b"\x08\x06"
    src_ip_b = bytes(map(int, src_ip.split(".")))
    dst_ip_b = bytes(map(int, dst_ip.split(".")))
    arp = struct.pack(">HHBBH", 0x0001, 0x0800, 6, 4, op) + src_mac_b + src_ip_b + dst_mac_b + dst_ip_b
    # Pad to minimum 60 bytes frame
    frame = eth + arp
    if len(frame) < 60:
        frame += b"\x00" * (60 - len(frame))
    return frame

def build_can_encapsulated(frame_id, dlc, payload_hex):
    def to_int(x, base=16):
        if x is None: return 0
        if isinstance(x, int): return x
        try: return int(str(x), base)
        except: return 0
    payload = bytes.fromhex(payload_hex) if payload_hex else b""
    hdr = struct.pack(">IBB", to_int(frame_id), to_int(dlc, 10), 0x00) + b"\x00\x00"
    return hdr + payload

def build_someip_header(service_id, method_id, length, client_id, session_id, protocol_version, interface_version, message_type, return_code):
    def to_int(x, base=16):
        if x is None: return 0
        if isinstance(x, int): return x
        try: return int(str(x), base)
        except: return 0

    cid = to_int(client_id)
    sid = to_int(session_id)
    return struct.pack(">HHIIBBBB", 
                       to_int(service_id), 
                       to_int(method_id), 
                       to_int(length, 10), 
                       (cid << 16) | sid,
                       to_int(protocol_version),
                       to_int(interface_version),
                       to_int(message_type),
                       to_int(return_code))

def build_ptp_header(msg_type, seq_id, control=0x00, log_interval=0x7F):
    # PTP common header (34 bytes)
    # 0: transportSpecific (4b) | messageType (4b)
    # 1: reserved (4b) | versionPTP (4b)
    # 2: messageLength (2)
    # 4: domainNumber (1)
    # 5: reserved1 (1)
    # 6: flags (2)
    # 8: correctionField (8)
    # 16: reserved2 (4)
    # 20: sourcePortIdentity (10)
    # 30: sequenceId (2)
    # 32: controlField (1)
    # 33: logMessageInterval (1)
    return struct.pack(">BBHBBH Q I 10s H BB",
                       (0x0 << 4) | (msg_type & 0x0F),
                       0x02, # version 2
                       44 if msg_type != 0x0B else 64, # length
                       0, # domain
                       0, # reserved
                       0, # flags
                       0, # correction
                       0, # reserved2
                       b"\x00"*10, # sourcePortIdentity
                       seq_id,
                       control,
                       log_interval)

def build_dlt_header(log_level, msg_type):
    # DLT Standard Header + Extended Header (simulated)
    # Standard: [Header (1)] [MSIN (1)] [Len (2)] [ECUID (4)]
    # Extended: [MSIN (1)] [SessID (4)] [Timestamp (4)]
    # MsgInfo (at offset 12 in payload): bits [1-3] type, [4-6] level
    msg_info = (log_level << 4) | (msg_type << 1) | 0x01
    std_hdr = struct.pack(">BBH4s", 0x35, 0x01, 16, b"ECU1") 
    ext_hdr = struct.pack(">BIIB", 0x01, 0x0001, 0, msg_info)
    return std_hdr + ext_hdr

def build_doip_header(version, payload_type, length):
    def to_int(x, base=16):
        if x is None: return 0
        if isinstance(x, int): return x
        try: return int(str(x), base)
        except: return 0
    return struct.pack(">BBHI", to_int(version), 0xFD if to_int(version) == 0x02 else 0xFE, to_int(payload_type), to_int(length, 10))

def generate_individual_tests(scenario_file, out_dir):
    with open(scenario_file, "r") as f:
        scenarios = json.load(f)
    
    ensure_dir(out_dir)
    
    for rule_id, rule_data in scenarios.items():
        print(f"Generating tests for {rule_id}: {rule_data['description']}")
        
        for scenario in rule_data.get('scenarios', []):
            try:
                filename = f"{scenario['type']}_{rule_id}.pcap"
                filepath = os.path.join(out_dir, filename)
                pkts = []
                t = time.time()
                
                proto = rule_data.get('protocol', 'UNKNOWN').upper()

                if proto in ("CAN", "CAN_FD", "CAN-FD"):
                    intervals = scenario.get('intervals_ms', [10] * (len(scenario.get('payloads', [0])) or 1))
                    meta = {"_expected_ms": intervals[0], "_expected_dlc": scenario.get('dlc', 8)}
                    if proto in ("CAN_FD", "CAN-FD"):
                        meta["_is_fd"] = True
                        meta["_brs"] = scenario.get("brs", 1)  # Enable BRS by default for FD tests
                        meta["_protocol"] = "CAN_FD"
                    
                    for i, interval in enumerate(intervals):
                        t += interval / 1000.0
                        payload_hex = scenario.get('payload', '0011223344556677')
                        if 'payloads' in scenario: payload_hex = scenario['payloads'][i]
                        payload = build_can_encapsulated(scenario.get('frame_id', '0x111'), scenario.get('dlc', 8), payload_hex)
                        pkt_meta = meta.copy()
                        for k, v in scenario.items():
                            if k not in ['type', 'description', 'intervals_ms', 'payloads', 'frame_id', 'dlc', 'expected']:
                                pkt_meta[k] = v
                        pkts.append((t, build_ether_ip_udp("192.168.1.10", "192.168.1.50", 30000, 30000, payload, metadata=pkt_meta)))
                
                elif proto == "SOMEIP":
                    if 'sequence' in scenario:
                        for step in scenario.get('sequence', []):
                            if not isinstance(step, dict): continue
                            t += 0.1
                            s_type = step.get('type')
                            if s_type == "SD_OFFER_SERVICE":
                                sd_payload = b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01" 
                                pkts.append((t, build_ether_ip_udp("192.168.1.10", "224.0.0.1", 30490, 30490, sd_payload)))
                            elif s_type == "SOMEIP_REQUEST":
                                someip_hdr = build_someip_header(step.get('service_id', '0x1234'), step.get('method_id', '0x0001'), 8, "0x1111", "0x0001", "0x01", "0x01", "0x00", "0x00")
                                pkts.append((t, build_ether_ip_udp("192.168.1.10", "192.168.1.50", 30501, 30501, someip_hdr)))
                    else:
                        t += 0.1
                        someip_hdr = build_someip_header(scenario.get('service_id', '0x1234'), scenario.get('method_id', '0x0001'), 8, "0x1111", "0x0001", "0x01", "0x01", scenario.get('message_type', '0x00'), scenario.get('return_code', '0x00'))
                        pkts.append((t, build_ether_ip_udp("192.168.1.10", "192.168.1.50", 30501, 30501, someip_hdr)))
                
                elif proto == "LIN":
                    t += 0.1
                    lin_payload = struct.pack(">BB", int(str(scenario.get('sync_byte', '0x55')), 16), int(str(scenario.get('protected_id', '0x00')), 16)) + bytes.fromhex(scenario.get('data', '0000')) + b"\x00" 
                    pkts.append((t, build_ether_ip_udp("192.168.1.100", "192.168.1.255", 10003, 10003, lin_payload)))

                elif proto == "DOIP":
                    if 'sequence' in scenario:
                        for step in scenario['sequence']:
                            t += 0.1
                            if step == "ROUTING_ACTIVATION":
                                doip = build_doip_header(0x02, 0x0005, 7) + b"\x11\x22\x00\x00\x00\x00\x00"
                                pkts.append((t, build_ether_ip_udp("172.31.1.10", "172.31.1.50", 13400, 13400, doip)))
                            elif step == "UDS_REQUEST":
                                uds = build_doip_header(0x02, 0x8001, 6) + b"\x11\x22\x10\x00\x10\x01"
                                pkts.append((t, build_ether_ip_udp("172.31.1.10", "172.31.1.50", 13400, 13400, uds)))
                    else:
                        t += 0.1
                        doip = build_doip_header(int(str(scenario.get('version', '0x02')), 16), int(str(scenario.get('payload_type', '0x0001')), 16), scenario.get('length', 0))
                        pkts.append((t, build_ether_ip_udp("172.31.1.10", "172.31.1.50", 13400, 13400, doip)))

                elif proto == "PTP":
                    if 'intervals_ms' in scenario:
                        for interval in scenario['intervals_ms']:
                            t += interval / 1000.0
                            pkts.append((t, build_ether_ip_udp("192.168.1.1", "192.168.1.2", 319, 319, build_ptp_header(0x00, 0))))
                    elif 'sequence' in scenario:
                        for step in scenario['sequence']:
                            t += 0.1
                            if step['type'] == "ANNOUNCE":
                                ptp_payload = build_ptp_header(0x0B, 0)
                                gm_id_bytes = bytes.fromhex(step['gm_id'].replace("0x", ""))
                                ptp_payload = ptp_payload[:20] + gm_id_bytes + ptp_payload[28:]
                                pkts.append((t, build_ether_ip_udp("192.168.1.1", "192.168.1.2", 320, 320, ptp_payload)))
                    else:
                        t += 0.1
                        meta = {"_sequence_id": scenario.get('sequence_id', 0)}
                        pkts.append((t, build_ether_ip_udp("192.168.1.1", "192.168.1.2", 319, 319, build_ptp_header(scenario.get('msg_type', 0), scenario.get('sequence_id', 0)), metadata=meta)))

                elif proto == "SECOC":
                    t += 0.1
                    secoc_pdu = b"\x11\x22\x33\x44" + b"\x00\x01" + (b"\xBA\xAD\xCA\xFE" if scenario.get('mac_status') != "INVALID" else b"\xDE\xAD\xBE\xEF")
                    payload = build_can_encapsulated("0x600", len(secoc_pdu), secoc_pdu.hex())
                    pkts.append((t, build_ether_ip_udp("192.168.1.10", "192.168.1.50", 30000, 30000, payload, metadata={"_is_secoc": True})))

                elif proto == "DLT":
                    t += 0.1
                    payload = build_dlt_header(int(str(scenario.get('log_level', 1)), 10), int(str(scenario.get('message_type', 0)), 10)) + b"DLT LOG"
                    pkts.append((t, build_ether_ip_udp("10.0.0.1", "10.0.0.2", 3490, 3490, payload, metadata={"_log_level": scenario.get('log_level', 1)})))

                elif proto == "FLEXRAY":
                    t += 0.005
                    pkts.append((t, build_ether_ip_udp("10.0.0.1", "10.0.0.2", 30001, 30001, b"\xFC\x00\x11\x22")))

                elif proto == "TLS" or proto == "IPSEC":
                    t += 0.1
                    pkts.append((t, build_ether_ip_udp("10.0.0.1", "10.0.0.2", 443 if proto == "TLS" else 500, 443 if proto == "TLS" else 500, b"\x17\x03\x03\x00\x01\xFF")))

                elif proto == "ICMP":
                    # Build proper ICMP packets with IP proto=1 so pcap_reader detects them
                    icmp_type = scenario.get('icmp_type', 8)  # default: Echo Request
                    for i in range(scenario.get('count', 1)):
                        t += 0.001
                        pkts.append((t, build_ether_ip_icmp(
                            scenario.get('src', '10.0.0.1'),
                            scenario.get('dst', '10.0.0.2'),
                            icmp_type=icmp_type,
                            icmp_code=scenario.get('icmp_code', 0)
                        )))

                elif proto == "ARP":
                    op = scenario.get('op', 1)  # 1=request, 2=reply
                    src_ip = scenario.get('src_ip', '192.168.1.10')
                    dst_ip = scenario.get('dst_ip', '192.168.1.1')
                    src_mac = scenario.get('src_mac', '00:11:22:33:44:55')
                    dst_mac = scenario.get('dst_mac', 'ff:ff:ff:ff:ff:ff')
                    for i in range(scenario.get('count', 1)):
                        t += 0.1
                        pkts.append((t, build_ether_arp(src_ip, dst_ip, src_mac, dst_mac, op=op)))

                elif proto in ("TCP", "ETH_TCP"):
                    if 'sequence' in scenario:
                        # Multi-packet TCP state machine (handshake/teardown)
                        for step in scenario['sequence']:
                            t += 0.001
                            f = step.get('flags', 0x002)
                            if isinstance(f, str):  # e.g. "SYN"
                                _fmap = {"SYN": 0x002, "SYN-ACK": 0x012, "ACK": 0x010, "FIN": 0x011, "RST": 0x004}
                                f = _fmap.get(f.upper(), 0x002)
                            pkt = build_ether_ip_tcp(
                                step.get('src', '10.0.0.1'), step.get('dst', '10.0.0.2'),
                                step.get('sport', 12345), step.get('dport', 80),
                                seq=step.get('seq', 0), ack=step.get('ack', 0), flags=f
                            )
                            pkts.append((t, pkt))
                    else:
                        t += 0.1
                        f = scenario.get('flags', 0x002)
                        pkts.append((t, build_ether_ip_tcp(
                            scenario.get('src', '10.0.0.1'), scenario.get('dst', '10.0.0.2'),
                            scenario.get('sport', 12345), scenario.get('dport', 80),
                            flags=f
                        )))

                else:
                    t += 0.1
                    meta = {f"_{k}": v for k, v in scenario.items() if k not in ['type', 'description']}
                    pkts.append((t, build_ether_ip_udp("10.0.0.1", "10.0.0.2", 40000, 40000, b"\xDE\xAD\xBE\xEF", metadata=meta)))

                write_pcap(filepath, pkts)
                print(f"  - Generated {filename}")
            except Exception as e:
                print(f"  !! Error generating {rule_id}: {str(e)}")

if __name__ == "__main__":
    generate_individual_tests("tests/test_scenarios.json", "tests/pcaps")
