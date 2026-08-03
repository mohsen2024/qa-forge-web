from typing import List, Dict, Any, Optional
import os
import json
import struct
import logging
from backend.tools.automotive_pcap.iso_stack_engine import ISOTPReassembler, UdsStateMachine, SecOCAuditor
from backend.tools.automotive_pcap.can_fd_analyzer import CANFDAnalyzer
from backend.tools.automotive_pcap.rule_interpreter import AutomotiveRuleInterpreter

logger = logging.getLogger(__name__)

_PTP_DEFAULT_SYNC_INTERVAL_MS = 125
_PTP_DEFAULT_SYNC_INTERVAL_US = _PTP_DEFAULT_SYNC_INTERVAL_MS * 1000


class ExpertLogic:
    """
    Loadable Knowledge Base engine for Automotive Protocol Auditing.
    Supports L2-L7 protocol validation, stateful sequence tracking, and
    ARXML context correlation.
    """

    def __init__(self, kb_path: str = None):
        if kb_path is None:
            base_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
            self.kb_path = os.path.join(base_dir, "knowledge", "protocols.json")
        else:
            self.kb_path = kb_path

        self.kb = self._load_kb()
        stack_configs = self.kb.get("settings", {}).get("stack_configs", {})
        iso_15765_s3 = stack_configs.get("iso_15765_s3_timeout_s", 5.0)
        iso_15765_buf = stack_configs.get("iso_15765_buffer_timeout_s", 1.0)
        can_fd_max = stack_configs.get("can_fd_max_size_bytes", 1500)

        self.tp_reassembler = ISOTPReassembler(buffer_timeout_s=iso_15765_buf)
        self.uds_state = UdsStateMachine(s3_timeout_s=iso_15765_s3)
        self.secoc_auditor = SecOCAuditor()
        self.can_fd_auditor = CANFDAnalyzer(
            rules=self.kb.get("protocols", {}).get("CAN_FD", {}), 
            max_size_bytes=can_fd_max
        )

        self.rule_engine = AutomotiveRuleInterpreter(self.kb)

        self.arxml_context = {}
        self.pcap_services = {}
        self.can_timestamps = {}
        self.can_id_to_name = {}
        self.someip_svc_map = {}

        self.ptp_timestamps = {}
        self.ptp_expected_interval_us = _PTP_DEFAULT_SYNC_INTERVAL_US
        self.doip_activation_states = {}
        self.offered_services = set()

        # ICMP counters
        self.icmp_echo_counts: Dict[str, int] = {}
        self.icmp_unreach_counts: Dict[str, int] = {}

    def _load_kb(self) -> Dict[str, Any]:
        if not os.path.exists(self.kb_path):
            logger.error(f"Knowledge Base not found at {self.kb_path}")
            return {"protocols": {}, "expert_highlights": {}, "active_rules": {}}

        try:
            with open(self.kb_path, "r", encoding="utf-8") as f:
                data = json.load(f)
                if not data or ("active_rules" not in data and "rule_registry" not in data):
                    logger.warning(f"Knowledge Base at {self.kb_path} appears empty or malformed.")
                return data
        except Exception as e:
            logger.error(f"Failed to parse Knowledge Base at {self.kb_path}: {e}")
            return {"protocols": {}, "expert_highlights": {}, "active_rules": {}}

    def set_arxml_context(self, context: Dict[str, Any]):
        self.arxml_context = context
        self.can_id_to_name = {}

        if "network_nodes" in context:
            for node in context["network_nodes"]:
                if node.get("can_id") is not None:
                    self.can_id_to_name[node["can_id"]] = node["name"]

        self.someip_svc_map = {}
        self.signal_map = {}
        if "someip_services" in context:
            for s in context["someip_services"]:
                s_id = s.get("service_id")
                s_name = s.get("name")
                if s_id is not None:
                    self.someip_svc_map[s_id] = s_name

        if "signal_catalogue" in context:
            for s in context["signal_catalogue"]:
                cid = s.get("can_id")
                if cid not in self.signal_map:
                    self.signal_map[cid] = []
                self.signal_map[cid].append(s)

        ptp_cfg = context.get("ptp_config", {})
        if "sync_interval_us" in ptp_cfg:
            self.ptp_expected_interval_us = ptp_cfg["sync_interval_us"]

    def detect_missing_services(self) -> List[Dict[str, Any]]:
        findings = []
        if not self.arxml_context:
            return []

        seen_service_ids = {k[1] for k in self.pcap_services.keys() if isinstance(k, (tuple, list)) and len(k) >= 2}
        someip_context = self.arxml_context.get("someip_services", [])

        if isinstance(someip_context, list):
            for svc in someip_context:
                svc_id = svc.get("service_id")
                svc_name = svc.get("name")
                
                try:
                    svc_int = int(svc_id)
                    svc_label = f"0x{svc_int:04X}"
                except (ValueError, TypeError):
                    svc_int = None
                    svc_label = str(svc_id)

                if svc_int is not None and svc_int not in seen_service_ids:
                    findings.append({
                        "packet_id": 0,
                        "severity": "WARNING",
                        "protocol": "SOME/IP-SD / ARXML",
                        "message": f"Service defined but not observed: {svc_name} ({svc_label})",
                        "root_cause": "The service is defined in the ARXML but no traffic was detected."
                    })
        return findings

    def trace_someip_service(self, src: str, service_id: int, is_offer: bool = False) -> Optional[Dict[str, Any]]:
        key = (src, service_id)
        if key not in self.pcap_services:
            self.pcap_services[key] = {"count": 0}
        self.pcap_services[key]["count"] += 1
        if is_offer:
            self.offered_services.add(key)
        return None

    def audit_uds_nrc(self, pkt_id: int, node_id: str, service_id: int, nrc_byte: int, metadata: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        node_name = self.can_id_to_name.get(node_id, str(node_id))
        nrc_hex = f"0x{nrc_byte:02X}"
        uds_kb = self.kb.get("iso_layers", {}).get("L4", {}).get("doip", {}).get("nrc_codes", {})
        meaning = uds_kb.get(nrc_hex, {}).get("meaning", "Unknown NRC")

        data = {
            "pkt_id": pkt_id,
            "nrc_byte": nrc_byte,
            "operation": service_id,
            "stream_id": node_id,
            "meaning": meaning
        }
        data.update({k: v for k, v in metadata.items() if k.startswith("_")})

        all_findings = self.rule_engine.evaluate("UDS", data)
        if all_findings:
            f = all_findings[0]
            f["protocol"] = f"UDS ({node_name})"
            f["message"] = f"{meaning} ({nrc_hex})"
            logger.debug(f"Found UDS Finding: {f['message']}")
            if nrc_byte in [0x33, 0x35, 0x7F]:
                f["security"] = True
                f["threat_model_ref"] = "STRIDE:ElevationOfPrivilege"
            return f
        return None

    def audit_xcp(self, pkt_id: int, src: str, dst: str, cmd_byte: int, payload_len: int, metadata: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        stream_id = f"XCP_{src}->{dst}"
        data = {
            "pkt_id": pkt_id,
            "command_code": f"0x{cmd_byte:02X}",
            "payload_len": payload_len,
            "stream_id": stream_id,
            "action": "CONNECT" if cmd_byte == 0xFF else "OTHER"
        }
        if metadata:
            data.update({k: v for k, v in metadata.items() if k.startswith("_")})
        return self.rule_engine.evaluate("XCP", data)

    def audit_dlt(self, pkt_id: int, src: str, log_level: int, msg_type: int, metadata: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        data = {
            "pkt_id": pkt_id,
            "log_level": str(log_level),
            "message_type": str(msg_type),
            "stream_id": f"DLT_{src}"
        }
        if metadata:
            data.update({k: v for k, v in metadata.items() if k.startswith("_")})
        findings = self.rule_engine.evaluate("DLT", data)
        if findings:
            logger.debug(f"Found DLT Finding: {findings[0].get('message')}")
        return findings

    def audit_doip(self, pkt_id: int, src: str, dst: str, payload_type: int, is_activation: bool, payload: bytes, metadata: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        # BUG-H02 FIX: Capture the pre-evaluation activation state so rules like
        # DOIP_V003 (diagnostic before activation) see the state *before* this
        # packet is processed, not after.
        session_key = f"{src}_to_{dst}"
        routing_activated_before = self.doip_activation_states.get(session_key, False)

        # Now update the state (for subsequent packets)
        if payload_type == 0x0006 and len(payload) >= 5:
            if payload[4] in (0x10, 0x11):
                self.doip_activation_states[session_key] = True

        header_len = -1
        if metadata and "_header_payload_len" in metadata:
            try:
                header_len = int(metadata["_header_payload_len"])
            except Exception:
                pass

        # Use protocol version from metadata or fallback to KB default
        proto_ver = "0x02"
        if metadata and "_protocol_version" in metadata:
            ver = metadata["_protocol_version"]
            if isinstance(ver, int):
                proto_ver = f"0x{ver:02X}"
            else:
                proto_ver = str(ver)

        data = {
            "pkt_id": pkt_id,
            "payload_type": f"0x{payload_type:04X}",
            "doip_payload_type": payload_type,
            "is_activation": is_activation,
            "operation": payload_type,
            "stream_id": "GLOBAL",
            # BUG-H02 FIX: Use pre-evaluation state for rule checks.
            "routing_activation": routing_activated_before,
            "reserved_violation": metadata.get("_reserved_violation", False) if metadata else False,
            "invalid_len": metadata.get("_invalid_len", False) if metadata else False,
            "payload_len": len(payload),
            "header_payload_len": metadata.get("_header_payload_len", 0) if metadata else 0,
            "action": ("routing_activated" if (payload_type == 0x0006 and routing_activated_before)
                       else "UDS_request" if payload_type == 0x8001
                       else f"0x{payload_type:04X}"),
            "protocol_version": proto_ver
        }

        if metadata:
            data.update({k: v for k, v in metadata.items() if k.startswith("_")})

        if payload_type == 0x0006 and len(payload) >= 5:
            data["response_code_hex"] = f"0x{payload[4]:02X}"
            data["response_code"] = payload[4]

        findings = []

        if payload_type == 0x8001 and not routing_activated_before:
            data["action"] = "UDS_request"

        findings.extend(self.rule_engine.evaluate("DoIP", data))
        return findings

    def audit_someip_sd(self, pkt_id: int, src: str, msg_id: int, msg_type: int, metadata: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        # BUG-M05 FIX: For Service Discovery messages the 32-bit header message ID
        # is always 0xFFFF8100 (SD magic value), NOT a packed service+method ID.
        # The actual service_id is in the SD entry array in the payload body.
        # We rely on metadata["_service_id"] if the pcap_reader parsed it, or
        # default to 0 to avoid producing a bogus 0xFFFF service_id.
        service_id = 0
        if metadata and "_service_id" in metadata:
            service_id = int(metadata["_service_id"])
        elif msg_id != 0xFFFF8100:
            # Non-SD message: the high 16 bits are the real service ID.
            service_id = (msg_id >> 16)

        stream_id = f"SOMEIP_SD_{src}"

        is_offer = (msg_type == 0x01)
        is_request = (msg_type == 0x00)

        data = {
            "pkt_id": pkt_id,
            "message_id": hex(msg_id),
            "message_type": msg_type,
            "service_id": service_id,
            "stream_id": f"SOMEIP_{service_id}",
            "sub_protocol": "SOMEIP_SD",
            "action": "OfferService" if is_offer else ("Request" if is_request else "OTHER")
        }
        if metadata:
            data.update({k: v for k, v in metadata.items() if k.startswith("_")})
            if "_service_id" in metadata:
                data["service_id"] = metadata["_service_id"]
                data["stream_id"] = f"SOMEIP_{metadata['_service_id']}"

        self.trace_someip_service(src, service_id, is_offer=is_offer)

        if is_offer:
            data["packet_count"] = 1
            data["sd_offer_rate"] = 1

        return self.rule_engine.evaluate("SOMEIP", data)

    def audit_udp_flood(self, pkt_id: int, src: str, dst: str, dport: int, vlan: Optional[int] = None, metadata: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        return self.audit_ethernet(pkt_id, src, dst, vlan, "UDP", {
            "dst_port": dport,
            "increment": True,
            "action": "flood_check"
        }, metadata=metadata)

    def audit_signals(self, pkt_id: int, can_id: int, data: bytes) -> List[Dict[str, Any]]:
        findings = []
        node_name = self.can_id_to_name.get(can_id, f"0x{can_id:03X}")
        signals = self.signal_map.get(can_id, [])

        if not signals or not data:
            return []

        data_len = len(data)

        for sig in signals:
            try:
                start = sig["start_bit"]
                length = sig["bit_length"]
                byte_order = sig.get("byte_order", "intel").lower()

                # BUG-H09 FIX: DBC/ARXML signals can be Intel (little-endian) or
                # Motorola (big-endian). The extraction formula differs.
                if byte_order in ("motorola", "big_endian", "msbfirst"):
                    # Motorola: start_bit is the MSB position in the flat bit array
                    # assembled byte[0]-MSB first.
                    bit_str = ''.join(f'{b:08b}' for b in data)
                    val_bits = bit_str[start:start + length]
                else:
                    # Intel (default): start_bit is the LSB bit position where
                    # bit 0 = LSB of byte 0.  We extract by value of the frame
                    # integer directly.
                    frame_val = int.from_bytes(data, byteorder='little')
                    mask = (1 << length) - 1
                    val_bits = None  # not used for Intel path
                    raw_val = (frame_val >> start) & mask

                if val_bits is not None:
                    if len(val_bits) < length:
                        continue
                    raw_val = int(val_bits, 2)

                phys_val = raw_val * sig.get("factor", 1.0) + sig.get("offset", 0.0)

                sig_data = {
                    "pkt_id": pkt_id,
                    "signal_name": sig["name"],
                    "raw_value": raw_val,
                    "phys_value": phys_val,
                    "unit": sig.get("unit", "raw"),
                    "stream_id": f"{node_name}_{sig['name']}"
                }

                if any(kw in sig["name"] for kw in ["Brake", "Steer", "Accel"]):
                    sig_data["is_critical"] = True

                sig_findings = self.rule_engine.evaluate("SIGNAL", sig_data)
                for f in sig_findings:
                    f["protocol"] = f"SIGNAL ({node_name})"
                    f["message"] = f"Signal '{sig['name']}' violation: {phys_val} {sig.get('unit', '')}"
                    findings.append(f)

            except Exception:
                continue

        return findings

    def audit_someip(self, pkt_id: int, src: str, dst: str, service_id: int, method_id: int, msg_type: int, return_code: int, payload_len: int, protocol_version: int = 1, interface_version: int = 1, metadata: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        data = {
            "pkt_id": pkt_id,
            "service_id": service_id,
            "method_id": method_id,
            "message_type": msg_type,
            "return_code": return_code,
            "payload_len": payload_len,
            "protocol_version": f"0x{protocol_version:02X}",
            "interface_version": f"0x{interface_version:02X}",
            "stream_id": f"SOMEIP_{service_id}_{method_id}",
            "sub_protocol": "SOMEIP_RPC",
            "action": "Request"
        }
        if metadata:
            data.update({k: v for k, v in metadata.items() if k.startswith("_")})
            if "_protocol_version" in metadata:
                data["protocol_version"] = str(metadata["_protocol_version"])
            if "_interface_version" in metadata:
                data["interface_version"] = str(metadata["_interface_version"])

        return self.rule_engine.evaluate("SOMEIP", data)

    def audit_uds(self, pkt_id: int, node_id: str, src_type: str, transport: str, payload: bytes, timestamp: float = 0, metadata: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        node_name = self.can_id_to_name.get(node_id, str(node_id))
        if not payload:
            return []

        sid = payload[0]
        sub_fn = payload[1] if len(payload) > 1 else 0

        is_response = (sid == 0x7F) or bool(sid & 0x40)

        violations = self.uds_state.update(node_id, sid, sub_fn, is_response=is_response, timestamp=timestamp)

        data = {
            "pkt_id": pkt_id,
            "sid": sid,
            "service": f"0x{sid:02X}",
            "action": f"0x{sid:02X}",
            "session": self.uds_state.nodes[node_id]["session"] if node_id in self.uds_state.nodes else "0x01",
            "stream_id": node_id,
            "is_error": sid == 0x7F,
            "nrc": f"0x{payload[2]:02X}" if sid == 0x7F and len(payload) > 2 else None,
            "nrc_byte": payload[2] if sid == 0x7F and len(payload) > 2 else None,
            "target_sid": f"0x{payload[1]:02X}" if sid == 0x7F and len(payload) > 1 else None
        }
        if metadata:
            data.update({k: v for k, v in metadata.items() if k.startswith("_")})
            if "_session" in metadata:
                data["session"] = str(metadata["_session"])

        findings = self.rule_engine.evaluate("UDS", data)

        for v in violations:
            msg = v.replace("_", " ").title()
            logger.debug(f"UDS State Violation: {msg}")
            findings.append({
                "packet_id": pkt_id,
                "severity": "CRITICAL",
                "protocol": f"UDS ({node_name})",
                "message": msg,
                "root_cause": "Illegal UDS state transition or session timeout."
            })

        return findings

    def audit_can(self, pkt_id: int, can_id: int, payload: bytes, metadata: Optional[Dict[str, Any]] = None, timestamp: float = 0) -> List[Dict[str, Any]]:
        """L2: Basic CAN Payload Audit (Data content security)"""
        cid_int = int(can_id) if isinstance(can_id, str) else can_id
        node_name = self.can_id_to_name.get(cid_int, f"0x{cid_int:03X}")
        data = {
            "pkt_id": pkt_id,
            "can_id": cid_int,
            "payload_hex": payload.hex() if payload else "",
            "length": len(payload) if payload else 0,
            "payload_len": len(payload) if payload else 0,
            "stream_id": f"0x{cid_int:03x}"
        }
        if metadata:
            data.update({k: v for k, v in metadata.items() if k.startswith("_")})

        proto = (metadata or {}).get("_protocol", "CAN")
        findings = self.rule_engine.evaluate(proto, data, timestamp=timestamp)
        for f in findings:
            f["protocol"] = f"{proto} ({node_name})"
        return findings

    def audit_lin(self, pkt_id: int, frame_id: int, payload: bytes, metadata: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        """L2: Local Interconnect Network (LIN) Audit"""
        try:
            fid_int = int(frame_id, 16) if isinstance(frame_id, str) and "0x" in frame_id else int(frame_id)
        except Exception:
            fid_int = 0
        node_name = self.can_id_to_name.get(fid_int, f"0x{fid_int:02X}")
        data = {
            "pkt_id": pkt_id,
            "frame_id": fid_int,
            # Keep can_id alias for backward-compat (but note: LIN IDs are 0-63)
            "can_id": fid_int,
            "data": payload.hex() if payload else "",
            "length": len(payload) if payload else 0,
            "stream_id": str(frame_id)
        }
        if payload:
            data["sync_byte"] = f"0x{payload[0]:02X}"

        if metadata:
            data.update({k: v for k, v in metadata.items() if k.startswith("_")})

        proto = (metadata or {}).get("_protocol", "LIN")
        findings = self.rule_engine.evaluate(proto, data)
        for f in findings:
            f["protocol"] = f"{proto} ({node_name})"
        return findings

    def audit_flexray(self, pkt_id: int, stream_id: str, payload: bytes, metadata: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        """L2: FlexRay Deterministic Bus Audit"""
        proto = (metadata or {}).get("_protocol", "FlexRay")
        data = {
            "pkt_id": pkt_id,
            "payload_len": len(payload) if payload else 0,
            "stream_id": f"FR_{stream_id}"
        }
        if metadata:
            data.update({k: v for k, v in metadata.items() if k.startswith("_")})

        findings = self.rule_engine.evaluate(proto, data)
        for f in findings:
            f["protocol"] = f"{proto} (Stream {stream_id})"
        return findings

    def audit_arp(self, pkt_id: int, psrc: str, pdst: str, hwsrc: str, hwdst: str, op: int, metadata: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        operation = "REPLY" if op == 2 else "REQUEST"
        data = {
            "pkt_id": pkt_id,
            "ip_address": psrc,
            "mac_address": hwsrc,
            "src_ip": psrc,
            "dst_ip": pdst,
            "src_mac": hwsrc,
            "dst_mac": hwdst,
            "sender_ip": psrc,
            "target_ip": pdst,
            "sender_mac": hwsrc,
            "target_mac": hwdst,
            "operation": operation,
            "count": 1,
            "gratuitous_arp_count": psrc == pdst,
            "stream_id": "GLOBAL_ARP"
        }
        if metadata:
            data.update({k: v for k, v in metadata.items() if k.startswith("_")})
        return self.rule_engine.evaluate("ARP", data)

    def audit_tcp(self, pkt_id: int, src: str, sport: int, dst: str, dport: int, seq: int, ack: int, payload_len: int, flags: str, window: int, metadata: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        flags_str = str(flags)
        is_syn = "S" in flags_str
        is_ack = "A" in flags_str
        is_rst = "R" in flags_str
        is_fin = "F" in flags_str
        
        # Determine TCP state for state machine rules
        if is_syn and not is_ack:
            state = "SYN"
        elif is_syn and is_ack:
            state = "SYN-ACK"
        elif not is_syn and is_ack:
            state = "ACK"
        elif is_fin:
            state = "FIN"
        elif is_rst:
            state = "RST"
        else:
            state = "OTHER"
        
        data = {
            "pkt_id": pkt_id,
            "src": src,
            "sport": sport,
            "dst": dst,
            "dport": dport,
            "flags": flags_str,
            "seq": seq,
            "seq_number": seq,
            "ack_number": ack,
            "payload_len": payload_len,
            "window_size": window,
            "is_syn": is_syn,
            "is_rst": is_rst,
            "is_fin": is_fin,
            "state": state,              # for state machine rules
            "action": state,             # backward compatibility
            "stream_id": f"TCP_TO_{dst}" if is_syn and not is_ack else f"TCP_{src}->{dst}"
        }
        if metadata:
            data.update({k: v for k, v in metadata.items() if k.startswith("_")})
        return self.rule_engine.evaluate("TCP", data)

    def audit_icmp(self, pkt_id: int, src: str, dst: str, icmp_type: int, metadata: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        flow_key = f"{src}->{dst}"
        if icmp_type == 8:
            self.icmp_echo_counts[flow_key] = self.icmp_echo_counts.get(flow_key, 0) + 1
            echo_count = self.icmp_echo_counts[flow_key]
            unreach_count = self.icmp_unreach_counts.get(flow_key, 0)
        elif icmp_type == 3:
            self.icmp_unreach_counts[flow_key] = self.icmp_unreach_counts.get(flow_key, 0) + 1
            echo_count = self.icmp_echo_counts.get(flow_key, 0)
            unreach_count = self.icmp_unreach_counts[flow_key]
        else:
            echo_count = self.icmp_echo_counts.get(flow_key, 0)
            unreach_count = self.icmp_unreach_counts.get(flow_key, 0)

        data = {
            "pkt_id": pkt_id,
            "icmp_type": icmp_type,
            "type": icmp_type,
            "count": 1,
            "icmp_echo_count": echo_count,
            "icmp_unreachable_count": unreach_count,
            "stream_id": f"ICMP_{src}->{dst}"
        }
        if metadata:
            data.update({k: v for k, v in metadata.items() if k.startswith("_")})
        return self.rule_engine.evaluate("ICMP", data)

    def audit_ip(self, pkt_id: int, src: str, dst: str, ttl: int, proto: int, metadata: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        data = {
            "pkt_id": pkt_id,
            "src": src,
            "dst": dst,
            "ttl": ttl,
            "protocol": proto,
            "protocol_type": str(proto),
            "stream_id": f"IP_{src}->{dst}"
        }
        if metadata:
            data.update({k: v for k, v in metadata.items() if k.startswith("_")})
            if "flags_df" not in data:
                flags_raw = metadata.get("flags", "")
                data["flags_df"] = 1 if "DF" in str(flags_raw) else 0
        return self.rule_engine.evaluate("IP", data)

    def audit_tls(self, pkt_id: int, src: str, dst: str, version: str, cipher_suite: str, is_alert: bool = False, metadata: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        data = {
            "pkt_id": pkt_id,
            "version": version,
            "cipher_suite": cipher_suite,
            "alert_level": "fatal" if is_alert else None,
            "stream_id": f"TLS_{src}->{dst}"
        }
        if metadata:
            data.update({k: v for k, v in metadata.items() if k.startswith("_")})
        return self.rule_engine.evaluate("TLS", data)

    def process_iso_tp_frame(self, pkt_id: int, can_id: int, payload: bytes, timestamp: float, metadata: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
        node_name = self.can_id_to_name.get(can_id, f"0x{can_id:03X}")

        tp_res = self.tp_reassembler.feed(can_id, payload, timestamp)
        if tp_res:
            violation = tp_res.get("violation")
            data = {
                "pkt_id": pkt_id,
                "violation": violation,
                "pci_type": tp_res.get("pci_type"),
                "cf_interval_ms": tp_res.get("cf_interval_ms"),
                # BUG-H04 FIX: Propagate a boolean flag so ISO-TP rules that use
                # _require_context or field_validation on _stmin_violation fire correctly.
                "_stmin_violation": bool(violation),
                "stream_id": str(can_id)
            }
            if metadata:
                data.update({k: v for k, v in metadata.items() if k.startswith("_")})

            rules_findings = self.rule_engine.evaluate("ISO_TP", data)
            if rules_findings:
                rf = rules_findings[0]
                rf["protocol"] = f"ISO-TP ({node_name})"
                return rf

            if tp_res["type"] == "DATA":
                return tp_res

        return None

    def audit_ethernet(self, pkt_id: int, src: str, dst: str, vlan: Optional[int], protocol: str, data_fields: Dict[str, Any], metadata: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        expected_vlan = self.arxml_context.get("vlan_mapping", {}).get(src)

        data = {
            "pkt_id": pkt_id,
            "vlan_id": vlan,
            "expected_vlan": expected_vlan,
            "stream_id": f"{src}->{dst}",
            "fields": {"Ethernet": data_fields},
            "sub_protocol": protocol,
            **data_fields
        }
        if metadata:
            data.update({k: v for k, v in metadata.items() if k.startswith("_")})

        findings = self.rule_engine.evaluate("Ethernet", data)
        p_up = protocol.upper()
        if p_up in ("ARP", "ICMP", "TCP", "UDP"):
            findings += self.rule_engine.evaluate(p_up, data)

        return findings

    def audit_can_timing(self, pkt_id: int, can_id: int, timestamp: float, dlc: int = 8, metadata: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        cid_int = int(can_id) if isinstance(can_id, str) else can_id
        id_hex = f"0x{cid_int:03x}"
        node_name = self.can_id_to_name.get(cid_int, id_hex)

        can_meta = self.kb.get("iso_specs", {}).get("L2", {}).get("can", {}).get("default_cycle_times", {})
        expected_ms = None
        expected_dlc = None

        if id_hex in can_meta:
            expected_ms = can_meta[id_hex].get("cycle_ms")
            expected_dlc = can_meta[id_hex].get("dlc", 8)

        if metadata:
            if "_expected_ms" in metadata:
                expected_ms = float(metadata["_expected_ms"])
            if "_expected_dlc" in metadata:
                expected_dlc = int(metadata["_expected_dlc"])

        data = {
            "pkt_id": pkt_id,
            "can_id": can_id,
            "dlc": dlc,
            "expected_dlc": expected_dlc,
            "stream_id": id_hex,
            "timestamp": timestamp,
            "expected_ms": expected_ms
        }
        if metadata:
            data.update({k: v for k, v in metadata.items() if k.startswith("_")})

        findings = []

        is_fd = False
        proto = (metadata or {}).get("_protocol", "CAN")

        if metadata and "_is_fd" in metadata:
            is_fd = bool(metadata["_is_fd"])
            if is_fd and proto == "CAN":
                proto = "CAN_FD"
        elif dlc > 8:
            is_fd = True
            proto = "CAN_FD"

        if is_fd:
            brs = bool(metadata.get("_brs", True)) if metadata else True
            payload = metadata.get("_payload", b"") if metadata else b""
            fd_findings = self.can_fd_auditor.audit_frame(pkt_id, cid_int, payload, brs=brs)
            for ff in fd_findings:
                if not ff.get("rule_id"):
                    if "Padding" in ff["message"]:
                        ff["rule_id"] = "CANFD_V001"
                    elif "BRS" in ff["message"]:
                        ff["rule_id"] = "CANFD_V002"
                    else:
                        ff["rule_id"] = "CANFD_V003"
                findings.append(ff)

        if expected_ms and id_hex in self.can_timestamps:
            data["cycle_time_ms"] = (timestamp - self.can_timestamps[id_hex]) * 1000
            data["actual_ms"] = data["cycle_time_ms"]

        findings.extend(self.rule_engine.evaluate(proto, data, timestamp=timestamp))
        self.can_timestamps[id_hex] = timestamp

        for f in findings:
            f["protocol"] = f"{proto} ({node_name})"

        return findings

    def audit_security_headers(self, pkt_id: int, protocol: str, info: str, payload: Optional[bytes] = None, metadata: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        all_results = []
        data = {
            "pkt_id": pkt_id,
            "info": info,
            "payload": payload,
            "payload_len": len(payload) if payload else 0
        }
        if metadata:
            data.update({k: v for k, v in metadata.items() if k.startswith("_")})

        if protocol.upper() == "SECOC" and payload:
            data["stream_id"] = "SecOC_Native"
            policy = self.kb.get("iso_layers", {}).get("L7", {}).get("secoc", {})
            node_id = metadata.get("_node_id") or metadata.get("can_id") or "unknown"
            violations = self.secoc_auditor.audit(payload, policy, node_id=str(node_id))

            if len(payload) >= 10:
                data["data"] = payload[0:4].hex()
                freshness = payload[4:6].hex()
                mac = payload[6:10].hex()
                data["freshness_value"] = freshness
                data["authenticator"] = mac
            elif len(payload) >= 6:
                data["data"] = payload[0:4].hex()
                freshness = payload[4:6].hex()
                data["freshness_value"] = freshness
                data["authenticator"] = None

            findings = self.rule_engine.evaluate("SecOC", data)
            if findings:
                all_results.extend(findings)
                return all_results

            if violations:
                highlight = self.kb.get("expert_highlights", {}).get("SECOC_MAC_FAILURE")
                all_results.append({
                    "packet_id": pkt_id,
                    "rule_id": "SECOC_V004",
                    "id": "SECOC_V004",
                    "severity": "CRITICAL",
                    "protocol": "SecOC/L7",
                    "message": highlight or "SecOC MAC authentication failed; message integrity compromised or key mismatch.",
                    "root_cause": "Message integrity compromised or freshness value out of sync."
                })
            return all_results

        proto_map = {
            "MACSEC": "MACsec",
            "IPSEC": "IPsec",
            "ISAKMP": "ISAKMP",
            "TLS": "TLS"
        }

        proto_upper = protocol.upper()
        kb_proto = proto_map.get(proto_upper, proto_upper)

        if proto_upper in proto_map:
            data = {
                "pkt_id": pkt_id,
                "stream_id": f"{proto_upper}_Stream",
                "info": info,
                "payload_len": len(payload) if payload else 0
            }

            if proto_upper == "IPSEC" and payload and len(payload) >= 8:
                try:
                    spi, seq = struct.unpack(">II", payload[:8])
                    data["sequence_number"] = seq
                    data["protocol"] = "ESP" if info == "ESP" else "AH"
                except Exception:
                    pass

            if proto_upper == "ISAKMP":
                data["init_retries"] = "increment"
                data["action"] = "IKE_SA_INIT"

            findings = self.rule_engine.evaluate(kb_proto, data)
            return findings

        return []

    def audit_ptp(self, pkt_id: int, src: str, timestamp: float, msg_type: str = "SYNC", metadata: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        ts_us = int(timestamp * 1000000)

        if metadata and "_message_type" in metadata:
            msg_type = metadata["_message_type"]

        data = {
            "pkt_id": pkt_id,
            "message_type": msg_type,
            "action": msg_type,
            "stream_id": src
        }

        if metadata:
            data.update({k: v for k, v in metadata.items() if k.startswith("_")})
            if "_grandmaster_id" in metadata:
                data["grandmaster_id"] = metadata["_grandmaster_id"]
            if "_sequence_id" in metadata:
                data["sequence_id"] = metadata["_sequence_id"]

        findings = []

        if msg_type == "SYNC":
            if src in self.ptp_timestamps:
                delta_us = ts_us - self.ptp_timestamps[src]
                data["actual_ms"] = delta_us / 1000.0
                data["jitter_us"] = abs(delta_us - self.ptp_expected_interval_us)
                findings = self.rule_engine.evaluate("PTP", data)
                self.ptp_timestamps[src] = ts_us
            else:
                self.ptp_timestamps[src] = ts_us
                findings = self.rule_engine.evaluate("PTP", data)
        else:
            findings = self.rule_engine.evaluate("PTP", data)

        for f in findings:
            f["protocol"] = "PTP"
        return findings

    def audit_udp(self, pkt_id: int, src: str, sport: int, dst: str, dport: int, payload_len: int, metadata: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        data = {
            "pkt_id": pkt_id,
            "sport": sport,
            "dport": dport,
            "payload_len": payload_len,
            "stream_id": f"{src}:{sport}->{dst}:{dport}"
        }
        if metadata:
            data.update({k: v for k, v in metadata.items() if k.startswith("_")})
            # The udp_checksum_valid field should have been set by the PcapAnalyzer
            # If not present, default to True (no violation)
            if "udp_checksum_valid" not in data:
                data["udp_checksum_valid"] = True

        # BUG-C08 FIX: Do NOT call audit_udp_flood here.  audit_udp_flood calls
        # audit_ethernet which evaluates UDP rules a second time, duplicating every
        # UDP finding and inflating the AIS penalty.
        findings = self.rule_engine.evaluate("UDP", data)
        return findings

    def finalize_analysis(self, timestamp: float) -> List[Dict[str, Any]]:
        """
        Run final sweeps for states that might have timed out silently.
        """
        findings = []
        # Check UDS for silent S3 timeouts
        uds_violations = self.uds_state.evaluate_final_states(timestamp)
        for node_id, msg in uds_violations:
            node_name = self.can_id_to_name.get(node_id, str(node_id))
            logger.debug(f"UDS Final State Violation: {msg}")
            findings.append({
                "packet_id": -1, # End of capture
                "severity": "CRITICAL",
                "protocol": f"UDS ({node_name})",
                "message": msg.replace("_", " ").title(),
                "root_cause": "Illegal UDS state transition or session timeout."
            })
            
        return findings