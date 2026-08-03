import os
from typing import List, Dict, Any, Optional
import logging
import time

logger = logging.getLogger(__name__)

from backend.tools.automotive_pcap.expert_engine import ExpertAnalyzer

_SOMEIP_SD_PORT = 30490
_SOMEIP_RPC_PORT_MIN = 30491
_SOMEIP_RPC_PORT_MAX = 30510


# FIX-BUG-6: Configurable packet cap — default raised from 1000 to 50 000.
_DEFAULT_MAX_PACKETS = int(os.getenv("QAF_MAX_PCAP_PACKETS", "50000"))


class PcapAnalyzer:
    @staticmethod
    def analyze_pcap(filepath: str, max_packets: int = _DEFAULT_MAX_PACKETS,
                     arxml_data: Optional[Dict[str, Any]] = None,
                     metadata: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        V3 High-Performance PCAP Parser for Automotive Networks.
        Extracts L2-L7 metadata and dispatches to the Expert Engine.
        """
        start_time = time.time()
        try:
            from scapy.all import PcapReader, IP, TCP, UDP, Ether, ARP, ICMP, Raw, load_layer, load_contrib
            import contextlib
            import sys
            import io
            _devnull = open(os.devnull, "w")
            with contextlib.redirect_stderr(_devnull):
                try:
                    load_layer("can")
                    load_contrib("isotp")
                    load_contrib("automotive.flexray")
                    load_contrib("automotive.lin")
                except Exception:
                    pass
            _devnull.close()
            try:
                from scapy.layers.can import CAN
            except ImportError:
                CAN = None
            try:
                from scapy.contrib.automotive.flexray import FlexRay
                from scapy.contrib.automotive.lin import LIN
            except ImportError:
                try:
                    from scapy.layers.automotive.flexray import FlexRay
                    from scapy.layers.automotive.lin import LIN
                except ImportError:
                    FlexRay = None
                    LIN = None
            try:
                from scapy.layers.tls.all import TLS
                has_tls = True
            except ImportError:
                has_tls = False
        except ImportError:
            raise ImportError("scapy is not installed.")

        if not os.path.exists(filepath):
            raise FileNotFoundError(f"PCAP file not found: {filepath}")

        # Use context manager to ensure file handle is closed
        try:
            pcap_reader = PcapReader(filepath)
        except Exception as e:
            raise ValueError(f"Failed to read PCAP: {str(e)}")

        expert = ExpertAnalyzer(arxml_data)

        kb_ports = expert.logic.kb.get("port_mappings", {})
        port_resolver = {}
        for k, v in kb_ports.items():
            try:
                port_resolver[int(k)] = v
            except (ValueError, TypeError):
                pass

        for p in range(_SOMEIP_SD_PORT, _SOMEIP_RPC_PORT_MAX + 1):
            port_resolver.setdefault(p, "SOME/IP")

        for p in [319, 320]:
            port_resolver.setdefault(p, "PTP")

        _SIM_PORTS = {10002: "FlexRay", 10003: "LIN", 30000: "CAN", 40000: "SIM_FALLBACK"}
        for p, proto in _SIM_PORTS.items():
            port_resolver.setdefault(p, proto)

        result_packets = []
        conversations = {}
        last_ts = 0

        can_id_to_macs: Dict[int, set] = {}

        # Per-CAN-ID timing and error counters
        _can_last_ts: Dict[int, float] = {}
        _can_cycle_times: Dict[int, List[float]] = {}
        _can_error_counts: Dict[str, int] = {}

        def _increment_can_error(field: str, can_id: int) -> int:
            k = f"{field}:{can_id}"
            _can_error_counts[k] = _can_error_counts.get(k, 0) + 1
            return _can_error_counts[k]

        def _build_can_timing_meta(can_id: int, timestamp: float, base_meta: Dict[str, Any]) -> Dict[str, Any]:
            enriched = dict(base_meta)
            last = _can_last_ts.get(can_id)
            if last is not None:
                delta_ms = (timestamp - last) * 1000.0
                enriched["cycle_time_ms"] = delta_ms

                default_cycle_times = (
                    expert.logic.kb
                    .get("iso_specs", {})
                    .get("L2", {})
                    .get("can", {})
                    .get("default_cycle_times", {})
                )
                hex_key = f"0x{can_id:X}"
                spec = default_cycle_times.get(hex_key) or default_cycle_times.get(str(can_id))
                if spec:
                    enriched["expected_ms"] = spec.get("cycle_ms", delta_ms)
                else:
                    history = _can_cycle_times.get(can_id, [])
                    if len(history) >= 2:
                        enriched["expected_ms"] = sum(history[-8:]) / len(history[-8:])

                history = _can_cycle_times.setdefault(can_id, [])
                history.append(delta_ms)
                if len(history) > 32:
                    history.pop(0)

            _can_last_ts[can_id] = timestamp

            for counter_field in [
                "bus_off_count", "ack_errors", "form_errors", "bit_errors",
                "stuffing_error_per_sec", "bus_load_percent",
            ]:
                if counter_field not in enriched:
                    enriched[counter_field] = base_meta.get(counter_field, 0)

            return enriched

        # Wrap the reader in a try-finally to ensure close
        try:
            for idx, pkt in enumerate(pcap_reader):
                if idx >= max_packets:
                    break
                pkt_id = idx + 1
                last_ts = float(pkt.time)

                try:
                    pkt_bytes = bytes(pkt)
                    raw_hex = pkt_bytes.hex()
                except Exception as _hex_exc:  # FIX-BUG-2
                    logger.debug("Pkt %d: failed to convert to bytes: %s", pkt_id, _hex_exc)
                    pkt_bytes = b""
                    raw_hex = "ERROR"

                current_offset = 0
                pkt_fields = {}
                for layer_cls in pkt.layers():
                    layer_name = layer_cls.__name__
                    try:
                        layer_inst = pkt[layer_cls]
                        layer_len = len(bytes(layer_inst))
                        layer_raw = bytes(layer_inst)
                        f_desc = {f.name: str(getattr(layer_inst, f.name)) for f in layer_inst.fields_desc}
                        f_desc["_offset"] = current_offset
                        f_desc["_length"] = layer_len
                        pkt_fields[layer_name] = f_desc
                        header_len = len(layer_raw) - len(bytes(layer_inst.payload))
                        current_offset += header_len
                    except Exception as _layer_parse_exc:  # FIX-BUG-2
                        logger.debug("Pkt %d: failed to extract layer %s: %s", pkt_id, layer_name, _layer_parse_exc)

                pkt_len = len(pkt_bytes)
                p_meta = {**(metadata or {}), "_size": pkt_len, "_timestamp": float(pkt.time)}

                src_ip = pkt[IP].src if IP in pkt else (pkt[Ether].src if Ether in pkt else "INTERNAL")
                dst_ip = pkt[IP].dst if IP in pkt else (pkt[Ether].dst if Ether in pkt else "INTERNAL")

                _SKIP_LAYERS = frozenset(["Raw", "Padding", "Ether", "Dot1Q", "LinuxSLL", "CookedLinux", "GRE"])
                base_proto = "Ethernet"
                for layer in reversed(pkt.layers()):
                    lname = layer.__name__
                    if lname not in _SKIP_LAYERS:
                        base_proto = lname
                        break

                pkt_info = {
                    "id": pkt_id,
                    "time": float(pkt.time),
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_mac": pkt[Ether].src if Ether in pkt else "",
                    "dst_mac": pkt[Ether].dst if Ether in pkt else "",
                    "protocol": base_proto,
                    "length": pkt_len,
                    "info": pkt.summary(),
                    "raw_hex": raw_hex,
                    "fields": pkt_fields,
                    "auto_type": "Other",
                    "stack": ["L2: Ethernet"],
                }

                expert.set_current_fields(pkt_fields)

                # ── L2: CAN / CAN-FD (with guard for missing CAN contrib) ─────────
                if CAN and pkt.haslayer(CAN):
                    pkt_info["stack"] = ["L2: CAN"]
                    can_id = pkt[CAN].identifier
                    brs = getattr(pkt[CAN], 'brs', 0) == 1
                    esi = getattr(pkt[CAN], 'esi', 0) == 1
                    auto_t = "CAN_FD" if brs or pkt[CAN].identifier > 0x7FF or pkt_len > 16 else "CAN"
                    pkt_info["auto_type"] = auto_t
                    pkt_info["protocol"] = auto_t
                    if brs:
                        pkt_info["stack"].append("CAN_FD (BRS)")

                    base_can_meta = {
                        **pkt_fields.get("CAN", {}),
                        **p_meta,
                        "brs": 1 if brs else 0,
                        "esi": 1 if esi else 0,
                        "fd_flags": 1 if brs else 0,
                        "brs_flag": 1 if brs else 0,
                    }

                    can_meta = _build_can_timing_meta(can_id, float(pkt.time), base_can_meta)

                    can_data = b""
                    can_layer = pkt[CAN]
                    if hasattr(can_layer, 'data') and can_layer.data:
                        can_data = bytes(can_layer.data)
                    elif pkt.haslayer(Raw):
                        can_data = bytes(pkt[Raw].load)
                    elif can_layer.payload:
                        try:
                            can_data = bytes(can_layer.payload)
                        except Exception:
                            pass

                    eff_len = len(can_data) if len(can_data) > 0 else getattr(can_layer, 'dlc', 0)
                    pkt_info["length"] = eff_len

                    expert.audit_can_timing(pkt_id, can_id, float(pkt.time), dlc=eff_len, metadata=can_meta)
                    expert.audit_can(pkt_id, can_id, can_data, metadata=can_meta, timestamp=float(pkt.time))

                    src_mac_str = pkt[Ether].src if Ether in pkt else ""
                    if src_mac_str:
                        prior_macs = can_id_to_macs.setdefault(can_id, set())
                        if prior_macs and src_mac_str not in prior_macs:
                            expert.log_finding("CRITICAL", pkt_id, "CAN", f"CAN ID 0x{can_id:X} source mismatch", "Masquerade")
                        prior_macs.add(src_mac_str)

                    if len(can_data) >= 8:
                        expert.audit_security(pkt_id, "SecOC", "Native CAN Payload", can_data, metadata=can_meta)

                    tp_res = expert.logic.process_iso_tp_frame(pkt_id, can_id, can_data, float(pkt.time), metadata=can_meta)
                    if tp_res:
                        if "protocol" in tp_res:
                            expert.log_finding(tp_res["severity"], pkt_id, tp_res["protocol"], tp_res["message"], tp_res["root_cause"])
                        elif tp_res.get("type") == "DATA":
                            pkt_info["stack"].append("L4: ISO-TP")
                            pkt_info["stack"].append("L7: UDS")
                            uds_meta = {**pkt_fields.get("CAN", {}), **p_meta}
                            expert.audit_uds(pkt_id, f"CAN_0x{can_id:X}", "ECU", "ISO-TP", tp_res["payload"], timestamp=float(pkt.time), metadata=uds_meta)

                    result_packets.append(pkt_info)
                    continue

                # ── L2/L3 Dispatch with guards for optional layers ────────────────
                is_arp = "ARP" in pkt
                is_ip = "IP" in pkt
                is_icmp = "ICMP" in pkt
                is_flexray = FlexRay and pkt.haslayer(FlexRay)
                is_lin = LIN and pkt.haslayer(LIN)
                is_tcp = pkt.haslayer(TCP)
                is_udp = pkt.haslayer(UDP)

                if is_flexray:
                    pkt_info["auto_type"] = "FLEXRAY"
                    fr_layer = pkt[FlexRay]
                    payload_bytes = bytes(fr_layer.payload) if hasattr(fr_layer, 'payload') else b""
                    expert.audit_flexray(
                        pkt_id,
                        str(getattr(fr_layer, 'slot_id', '0')),
                        payload_bytes,
                        metadata={**pkt_fields.get("FlexRay", {}), **p_meta}
                    )
                elif is_lin:
                    pkt_info["auto_type"] = "LIN"
                    lin_layer = pkt[LIN]
                    lin_frame_id = int(getattr(lin_layer, 'id', 0))
                    expert.audit_lin(pkt_id, lin_frame_id, bytes(lin_layer.payload), metadata={**pkt_fields.get("LIN", {}), **p_meta})
                elif is_arp:
                    pkt_info["auto_type"] = "ARP"
                    arp_layer = pkt["ARP"]
                    psrc = str(getattr(arp_layer, 'psrc', ''))
                    pdst = str(getattr(arp_layer, 'pdst', ''))
                    hwsrc = str(getattr(arp_layer, 'hwsrc', ''))
                    hwdst = str(getattr(arp_layer, 'hwdst', ''))
                    op = int(getattr(arp_layer, 'op', 0))
                    arp_meta = {**pkt_fields.get("ARP", {}), **p_meta}
                    expert.audit_arp(pkt_id, psrc, pdst, hwsrc, hwdst, op, metadata=arp_meta)
                elif is_ip:
                    pkt_info["stack"].append(f"L3: IPv{pkt[IP].version}")
                    ip_meta = {**pkt_fields.get("IP", {}), **p_meta}
                    expert.audit_ip(pkt_id, src_ip, dst_ip, pkt[IP].ttl, pkt[IP].proto, metadata=ip_meta)

                    if is_icmp:
                        pkt_info["auto_type"] = "ICMP"
                        icmp_meta = {**pkt_fields.get("ICMP", {}), **p_meta}
                        expert.audit_icmp(pkt_id, src_ip, dst_ip, pkt["ICMP"].type if "ICMP" in pkt else 8, metadata=icmp_meta)

                    if is_tcp or is_udp:
                        layer = pkt[TCP] if is_tcp else pkt[UDP]
                        sport, dport = layer.sport, layer.dport

                        # CAN-over-UDP (Simulation)
                        if is_udp and dport == 30000:
                            can_data = bytes(layer.payload)
                            if len(can_data) >= 6:
                                try:
                                    can_id = int.from_bytes(can_data[0:4], "big")
                                    dlc = can_data[4]
                                    # BUG-M07 FIX: byte 5 carries BRS/ESI flags for CAN-FD.
                                    flags_byte = can_data[5]
                                    is_fd_frame = bool(flags_byte & 0x04)  # BRS bit
                                    esi_bit = bool(flags_byte & 0x02)       # ESI (error state)
                                    real_payload = can_data[6:]
                                    can_meta = _build_can_timing_meta(can_id, float(pkt.time), metadata or {})
                                    can_meta["_brs"] = is_fd_frame
                                    can_meta["_esi"] = esi_bit
                                    can_meta["_is_fd"] = is_fd_frame
                                    # Inject synthetic CAN layer fields for rule engine
                                    pkt_fields["CAN"] = {
                                        "identifier": str(can_id),
                                        "dlc": str(dlc),
                                        "data": real_payload.hex(),
                                        "brs": str(int(is_fd_frame)),
                                        "esi": str(int(esi_bit)),
                                    }
                                    expert.set_current_fields(pkt_fields)
                                    expert.audit_can(pkt_id, can_id, real_payload, metadata=can_meta, timestamp=float(pkt.time))
                                    expert.audit_can_timing(pkt_id, can_id, float(pkt.time), dlc=dlc, metadata=can_meta)

                                    if len(real_payload) >= 8 and (metadata and metadata.get("_is_secoc")):
                                        expert.audit_security(pkt_id, "SecOC", "Simulated CAN Payload", real_payload, metadata=can_meta)

                                    pkt_info["auto_type"] = "CAN"
                                    pkt_info["stack"].append("L4: UDP")
                                    pkt_info["stack"].append("L7: CAN-Sim")
                                    result_packets.append(pkt_info)
                                    continue
                                except Exception:
                                    pass

                        # SOME/IP RPC Data
                        if is_udp and _SOMEIP_RPC_PORT_MIN <= dport <= _SOMEIP_RPC_PORT_MAX:
                            payload = bytes(layer.payload)
                            if len(payload) >= 16:
                                service_id = (payload[0] << 8) | payload[1]
                                method_id = (payload[2] << 8) | payload[3]
                                p_ver, i_ver = payload[12], payload[13]
                                msg_type, return_code = payload[14], payload[15]
                                someip_meta = {**pkt_fields.get(layer.__class__.__name__, {}), **(metadata or {})}
                                expert.audit_someip(pkt_id, src_ip, dst_ip, service_id, method_id, msg_type, return_code, len(payload), protocol_version=p_ver, interface_version=i_ver, metadata=someip_meta)
                            pkt_info["auto_type"] = "SOME/IP"
                            pkt_info["stack"].append("L4: UDP")
                            pkt_info["stack"].append("L7: SOME/IP")
                            result_packets.append(pkt_info)
                            continue

                        # Compute UDP checksum validity for UDP packets
                        udp_checksum_valid = True  # default if cannot compute
                        if is_udp:
                            try:
                                if IP in pkt:
                                    # Scapy's compute_checksum requires the IP pseudo header
                                    udp_layer = pkt[UDP]
                                    # Force recomputation (note: compute_checksum may not be available in all Scapy versions)
                                    if hasattr(udp_layer, 'compute_checksum'):
                                        computed = udp_layer.compute_checksum()
                                        udp_checksum_valid = (computed == udp_layer.chksum)
                                    else:
                                        udp_checksum_valid = True  # skip validation
                                else:
                                    udp_checksum_valid = True
                            except Exception:
                                udp_checksum_valid = False

                        if is_tcp:
                            pkt_info["stack"].append("L4: TCP")
                            tcp_meta = {**pkt_fields.get("TCP", {}), **(metadata or {})}
                            expert.audit_tcp(pkt_id, src_ip, sport, dst_ip, dport, layer.seq, getattr(layer, 'ack', 0), len(layer.payload), str(layer.flags), getattr(layer, 'window', 0), metadata=tcp_meta)
                        else:
                            pkt_info["stack"].append("L4: UDP")
                            udp_meta = {**pkt_fields.get("UDP", {}), **(metadata or {}), "udp_checksum_valid": udp_checksum_valid}
                            expert.audit_udp(pkt_id, src_ip, sport, dst_ip, dport, len(layer.payload), metadata=udp_meta)

                        app_proto = port_resolver.get(dport) or port_resolver.get(sport)
                        if app_proto:
                            pkt_info["auto_type"] = app_proto if app_proto != "CAN_ENCAP" else "CAN"
                            if app_proto == "DoIP" and hasattr(layer, "load") and layer.load:
                                payload = bytes(layer.load)
                                if len(payload) >= 8:
                                    p_ver = payload[0]
                                    p_type = (payload[2] << 8) | payload[3]
                                    p_len = (payload[4] << 24) | (payload[5] << 16) | (payload[6] << 8) | payload[7]
                                    doip_meta = {**pkt_fields.get(layer.__class__.__name__, {}), **(metadata or {})}
                                    doip_meta["_protocol_version"] = f"0x{p_ver:02X}"
                                    doip_meta["_header_payload_len"] = p_len
                                    # BUG-H08 FIX: payload[2] is the MSB of the payload-type field
                                    # (e.g. 0x80 for type 0x8001), NOT a reserved byte.
                                    # Per ISO 13400-2 §8.3 the sync-pattern must satisfy:
                                    #   payload[1] == 0xFF XOR payload[0]  (inverse proto-version)
                                    doip_meta["_reserved_violation"] = (payload[1] != (0xFF ^ payload[0]))
                                    doip_meta["_invalid_len"] = p_len != (len(payload) - 8)
                                    doip_meta["reserved_violation"] = doip_meta["_reserved_violation"]
                                    doip_meta["invalid_len"] = doip_meta["_invalid_len"]
                                    doip_meta["protocol_version"] = doip_meta["_protocol_version"]
                                    doip_meta["payload_len"] = len(payload) - 8
                                    doip_meta["header_payload_len"] = p_len
                                    is_activ = p_type in (0x0005, 0x0006)
                                    expert.audit_doip(pkt_id, src_ip, dst_ip, p_type, is_activ, payload[8:], metadata=doip_meta)

                            elif app_proto == "SOME/IP" and hasattr(layer, "load") and layer.load:
                                payload = bytes(layer.load)
                                if dport == _SOMEIP_SD_PORT or sport == _SOMEIP_SD_PORT:
                                    pkt_info["auto_type"] = "SOME/IP-SD"
                                    if len(payload) >= 16:
                                        msg_id = int.from_bytes(payload[0:4], "big")
                                        msg_type = payload[14]
                                        sd_meta = {**pkt_fields.get(layer.__class__.__name__, {}), **(metadata or {})}
                                        expert.audit_someip_sd(pkt_id, src_ip, msg_id, msg_type, metadata=sd_meta)
                                else:
                                    if len(payload) >= 16:
                                        someip_meta = {**pkt_fields.get(layer.__class__.__name__, {}), **(metadata or {})}
                                        p_ver, i_ver = payload[12], payload[13]
                                        expert.audit_someip(pkt_id, src_ip, dst_ip, (payload[0] << 8) | payload[1], (payload[2] << 8) | payload[3], payload[14], payload[15], len(payload), protocol_version=p_ver, interface_version=i_ver, metadata=someip_meta)

                            elif app_proto == "XCP" and hasattr(layer, "load") and layer.load:
                                xcp_meta = {**pkt_fields.get(layer.__class__.__name__, {}), **(metadata or {})}
                                expert.audit_xcp(pkt_id, src_ip, dst_ip, bytes(layer.load)[0] if layer.load else 0, len(layer.load), metadata=xcp_meta)

                            elif app_proto == "DLT" and hasattr(layer, "load") and layer.load:
                                dlt_payload = bytes(layer.load)
                                log_level = 0
                                msg_type = 0
                                if len(dlt_payload) >= 12:
                                    if dlt_payload[0] & 0x01:
                                        msg_info = dlt_payload[12] if len(dlt_payload) > 12 else 0
                                        msg_type = (msg_info >> 1) & 0x07
                                        log_level = (msg_info >> 4) & 0x07
                                dlt_meta = {**pkt_fields.get(layer.__class__.__name__, {}), **(metadata or {})}
                                expert.audit_dlt(pkt_id, src_ip, log_level, msg_type, metadata=dlt_meta)

                            elif app_proto == "LIN" and hasattr(layer, "load") and layer.load:
                                try:
                                    lin_id = int(sport)
                                except Exception:
                                    lin_id = 0
                                expert.audit_lin(pkt_id, lin_id, bytes(layer.load), metadata=metadata)

                            elif app_proto == "PTP" and hasattr(layer, "load") and layer.load:
                                ptp_payload = bytes(layer.load)
                                msg_type_code = ptp_payload[0] & 0x0F
                                ptp_types = {
                                    0: "SYNC", 1: "DELAY_REQ", 2: "PATH_DELAY_REQ",
                                    3: "PATH_DELAY_RESP", 8: "FOLLOW_UP", 9: "DELAY_RESP",
                                    0xA: "PATH_DELAY_RESP_FOLLOW_UP", 0xB: "ANNOUNCE",
                                    0xC: "SIGNALING", 0xD: "MANAGEMENT",
                                }
                                ptp_msg_type = ptp_types.get(msg_type_code, "UNKNOWN")
                                seq_id = (ptp_payload[30] << 8) | ptp_payload[31] if len(ptp_payload) >= 32 else 0
                                ptp_meta = {
                                    **pkt_fields.get("UDP", {}),
                                    "_message_type": ptp_msg_type,
                                    "_sequence_id": seq_id,
                                    "message_type": ptp_msg_type,
                                    "sequence_id": seq_id,
                                }
                                if ptp_msg_type == "ANNOUNCE" and len(ptp_payload) >= 28:
                                    gm_id = ptp_payload[20:28].hex()
                                    ptp_meta["_grandmaster_id"] = f"0x{gm_id}"
                                    ptp_meta["grandmaster_id"] = ptp_meta["_grandmaster_id"]
                                expert.audit_ptp(pkt_id, src_ip, float(pkt.time), metadata=ptp_meta)

                            elif app_proto == "SIM_FALLBACK" and metadata and metadata.get("_protocol"):
                                sim_proto = metadata.get("_protocol").upper()
                                payload = bytes(layer.load) if hasattr(layer, "load") and layer.load else b""
                                sim_meta = {**pkt_fields.get(layer.__class__.__name__, {}), **metadata}
                                sim_meta["payload"] = payload
                                if sim_proto in ("GLOBAL", "ETHERNET", "MACSEC", "IPSEC", "TSN", "ISAKMP", "ISO_TP", "UDP", "TCP", "ICMP", "IP", "ARP", "DOIP"):
                                    expert.audit_generic(pkt_id, sim_proto, metadata=sim_meta)
                                elif sim_proto == "UDS":
                                    expert.audit_uds(pkt_id, "SIM_NODE", "SIM_NODE", "SIM", payload, timestamp=float(pkt.time), metadata=sim_meta)
                                elif sim_proto in ("CAN", "LIN", "FLEXRAY", "CAN_FD", "SECOC", "SOMEIP"):
                                    expert.audit_generic(pkt_id, sim_proto, metadata=sim_meta)
                                pkt_info["stack"].append(f"L7: {sim_proto}")
                                pkt_info["auto_type"] = sim_proto

                # Ethernet layer checks (VLAN / EtherType)
                etype = pkt[Ether].type if Ether in pkt else 0
                if etype == 0x88E5:   # MACsec
                    # BUG-C07 FIX: audit_security_headers only merges keys starting with '_'.
                    # The raw Ethernet field dict uses plain names, so nothing was injected.
                    # Add explicit _is_macsec flags before passing to the audit.
                    macsec_meta = {
                        "_is_macsec": True,
                        "_is_macsec_vlan": True,
                        **{f"_{k}": v for k, v in (pkt_fields.get("Ethernet") or {}).items()},
                    }
                    expert.audit_security(pkt_id, "MACsec", "IEEE 802.1AE", metadata=macsec_meta)
                elif etype == 0x88F7:  # PTP
                    expert.audit_ptp(pkt_id, src_ip, float(pkt.time), metadata=pkt_fields.get("Ethernet") or {})

                conv_key = " <-> ".join(sorted([src_ip, dst_ip]))
                conversations.setdefault(conv_key, {"count": 0, "bytes": 0})
                conversations[conv_key]["count"] += 1
                conversations[conv_key]["bytes"] += pkt_len

                if pkt_info["auto_type"] != "Other":
                    pkt_info["protocol"] = pkt_info["auto_type"]
                result_packets.append(pkt_info)

        finally:
            if hasattr(pcap_reader, 'close'):
                pcap_reader.close()

        # BUG-M02 FIX: Wrap finalize() separately so errors produce a structured
        # response rather than bubbling as a raw exception string.
        try:
            expert_results = expert.finalize(total_packets=len(result_packets), last_timestamp=last_ts)
        except Exception as fin_exc:
            import traceback
            expert_results = {
                "findings": [],
                "timeline": [],
                "metrics": {
                    "ais_score": 0,
                    "error": f"Post-processing failed: {fin_exc}",
                    "traceback": traceback.format_exc(),
                }
            }

        return {
            "total_packets": len(result_packets),
            "analysis_time": time.time() - start_time,
            "packets": result_packets,
            "findings": expert_results["findings"],
            "offending_packets": expert_results.get("offending_packets", []),
            "summary": {
                "total_packets_parsed": len(result_packets),
                "unique_conversations": len(conversations),
                "expert_findings": len(expert_results["findings"]),
            },
            "expert_metrics": expert_results["metrics"],
            "conversations": [{"interaction": k, **v} for k, v in conversations.items()],
        }