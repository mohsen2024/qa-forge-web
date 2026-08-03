from typing import List, Dict, Any, Optional
from backend.tools.automotive_pcap.expert_logic import ExpertLogic
from backend.tools.cicd_analyzer.cicd_audit_manager import CicdAuditManager

class ExpertAnalyzer:
    """
    V2.5 Stateful Protocol Auditor for Automotive Ethernet & CAN.
    High-performance diagnostic engine (ISO 14229, ISO 13400, AUTOSAR).
    """

    def __init__(self, arxml_data: Optional[Dict[str, Any]] = None):
        self.logic = ExpertLogic()
        self.cicd_manager = CicdAuditManager()
        if arxml_data:
            self.logic.set_arxml_context(arxml_data)

        rules = self.logic.kb.get("protocols", {})
        self.tcp_rules = rules.get("TCP", {})
        self.udp_rules = rules.get("UDP", {})

        self.tcp_registry = {}
        self.sd_registry = {}
        self.doip_registry = {}
        self.xcp_registry = {}

        self._large_pkt_thresh = self.tcp_rules.get("large_pkt_threshold", 1400)
        self.findings = []
        self._seen_findings = set()
        self._rule_trigger_counts = {}
        self.ais_score = 100
        self.total_packets = 0
        self.current_pkt_fields = {}
        self.timeline = []
        self.offending_packets = [] # Collected for AI RCA

    def set_current_fields(self, fields: Dict[str, Any]):
        self.current_pkt_fields = fields

    def log_finding(self, severity: str, packet_id: int, protocol: str, message: str, root_cause: str, offset: int = -1, length: int = -1, rule_id: str = "GEN_001"):
        ecu_name = None
        combined = f"{message} {root_cause}"
        if "0x" in combined and self.logic.can_id_to_name:
            try:
                import re
                hex_matches = re.findall(r"0x([0-9a-fA-F]+)", combined)
                for h in hex_matches:
                    can_id = int(h, 16)
                    if can_id in self.logic.can_id_to_name:
                        ecu_name = self.logic.can_id_to_name[can_id]
                        message = f"[{ecu_name}] {message}"
                        break
            except Exception as _ecu_exc:  # FIX-BUG-2
                logger.debug("ECU name lookup failed: %s", _ecu_exc)

        msg_key = (protocol, message, packet_id)
        if msg_key in self._seen_findings: return
        self._seen_findings.add(msg_key)

        # Cap findings per rule to 50 to prevent memory exhaustion
        # and runaway loops on repetitive protocol errors (like bad checksums).
        self._rule_trigger_counts[rule_id] = self._rule_trigger_counts.get(rule_id, 0) + 1
        if self._rule_trigger_counts[rule_id] > 50:
            return

        asil_impact = self._compute_asil(severity, protocol)

        if offset == -1 and self.current_pkt_fields:
            try:
                ep = protocol.upper()
                synonyms = {
                    'ETH': ['ETHER', 'ETHERNET'],
                    'ISO_TP': ['CAN', 'ISOTP'],
                    'ISO-TP': ['CAN', 'ISOTP'],
                    'CANFD': ['CAN'],
                    'DOIP': ['DOIP', 'UDP', 'TCP'],
                    'SOMEIP': ['SOME'],
                    'SOME/IP': ['SOME'],
                    'UDS': ['DOIP', 'CAN', 'ISO_TP', 'ISOTP'],
                    'SECOC': ['CAN', 'UDP', 'PDU'],
                    'PTP': ['PTP'],
                    'ARP': ['ARP'],
                    'ICMP': ['ICMP'],
                    'TCP': ['TCP'],
                    'UDP': ['UDP']
                }
                targets = synonyms.get(ep, [ep])
                for layer_name, field_set in self.current_pkt_fields.items():
                    ln = layer_name.upper()
                    if any(t in ln for t in targets) or any(ln in t for t in targets):
                        if "_offset" in field_set:
                            offset = int(field_set["_offset"])
                            length = int(field_set.get("_length", -1))
                            break
            except Exception as _offset_exc:  # FIX-BUG-2
                logger.debug("Pkt %d: offset extraction failed for %s: %s", packet_id, protocol, _offset_exc)
                offset, length = -1, -1

        # Collected context for AI
        finding_meta = {
            "id": len(self.findings) + 1,
            "rule_id": rule_id,
            "packet_id": packet_id,
            "severity": severity,
            "asil_impact": asil_impact,
            "protocol": protocol,
            "ecu": ecu_name,
            "message": message,
            "root_cause": root_cause,
            "offset": offset,
            "length": length
        }
        self.findings.append(finding_meta)

        # Add to timeline if significant
        if severity in ["CRITICAL", "ERROR", "WARNING"]:
            self._add_timeline_event(packet_id, 0, f"PROTOCOL_VIOLATION", f"[{protocol}] {message}")

        # Capture raw trace if we have fields (for LLM context)
        if self.current_pkt_fields and len(self.offending_packets) < 10:
            self.offending_packets.append({
                "packet_id": packet_id,
                "protocol": protocol,
                "findings": [message],
                "layers": self.current_pkt_fields
            })

    @staticmethod
    def _compute_asil(severity: str, protocol: str) -> str:
        sev = severity.upper()
        proto = protocol.upper()
        asil_d_protos = {"DOIP", "SECOCPDU", "MACSEC", "IPSEC", "ESP", "AH", "IKE", "ISAKMP", "TLS", "PTP"}
        asil_b_protos = {"SOME/IP", "SOMEIP", "UDS", "OBD", "CAN", "LIN", "XCP", "DLT"}

        if sev == "CRITICAL":
            if any(p in proto for p in asil_d_protos): return "ASIL-D"
            if any(p in proto for p in asil_b_protos): return "ASIL-B"
            return "ASIL-A"
        elif sev == "ERROR":
            if any(p in proto for p in asil_d_protos): return "ASIL-B"
            if any(p in proto for p in asil_b_protos): return "ASIL-A"
            return "QM"
        elif sev == "WARNING":
            if any(p in proto for p in asil_d_protos): return "ASIL-B"
            if any(p in proto for p in asil_b_protos): return "ASIL-A"
            return "QM"
        return "QM"

    def audit_tcp(self, pkt_id: int, src: str, sport: int, dst: str, dport: int, seq: int, ack: int, payload_len: int, flags: str, window_size: int = 65535, vlan: Optional[int] = None, metadata: Optional[Dict[str, Any]] = None):
        flow_id = tuple(sorted([(src, sport), (dst, dport)]))
        last_seq = self.tcp_registry.get(flow_id, {}).get("last_seq", 0)
        is_retransmission = (seq == last_seq and payload_len > 0)
        self.tcp_registry[flow_id] = {"last_seq": seq}

        tcp_findings = self.logic.audit_tcp(pkt_id, src, sport, dst, dport, seq, ack, payload_len, flags, window_size, metadata=metadata)
        for f in tcp_findings:
            rid = f.get("rule_id") or f.get("id") or "TCP_V001"
            self.log_finding(f["severity"], f["packet_id"], f.get("protocol", "TCP"), f["message"], f["root_cause"], f.get("offset", -1), f.get("length", -1), rule_id=rid)

    def audit_udp(self, pkt_id: int, src: str, sport: int, dst: str, dport: int, payload_len: int, vlan: Optional[int] = None, metadata: Optional[Dict[str, Any]] = None):
        udp_findings = self.logic.audit_udp(pkt_id, src, sport, dst, dport, payload_len, metadata=metadata)
        for f in udp_findings:
            rid = f.get("rule_id") or f.get("id") or "UDP_V001"
            self.log_finding(f["severity"], f["packet_id"], f.get("protocol", "UDP"), f["message"], f["root_cause"], f.get("offset", -1), f.get("length", -1), rule_id=rid)

    def audit_arp(self, pkt_id: int, psrc: str, pdst: str, hwsrc: str, hwdst: str, op: int, metadata: Optional[Dict[str, Any]] = None):
        enriched = dict(metadata or {})
        enriched["action"] = "ARP_REQUEST" if op == 1 else "ARP_REPLY"
        enriched.setdefault("ip_address", psrc)

        findings = self.logic.audit_arp(pkt_id, psrc, pdst, hwsrc, hwdst, op, metadata=enriched)
        for f in findings:
            rid = f.get("rule_id") or f.get("id") or "ARP_V001"
            self.log_finding(f["severity"], pkt_id, f.get("protocol", "ARP"), f["message"], f["root_cause"], f.get("offset", -1), f.get("length", -1), rule_id=rid)

    def audit_icmp(self, pkt_id: int, src: str, dst: str, icmp_type: int, metadata: Optional[Dict[str, Any]] = None):
        findings = self.logic.audit_icmp(pkt_id, src, dst, icmp_type, metadata=metadata)
        for f in findings:
            rid = f.get("rule_id") or f.get("id") or "ICMP_V001"
            self.log_finding(f["severity"], pkt_id, "ICMP", f["message"], f["root_cause"], f.get("offset", -1), f.get("length", -1), rule_id=rid)

    def audit_ip(self, pkt_id: int, src: str, dst: str, ttl: int, proto: int, metadata: Optional[Dict[str, Any]] = None):
        findings = self.logic.audit_ip(pkt_id, src, dst, ttl, proto, metadata=metadata)
        for f in findings:
            rid = f.get("rule_id") or f.get("id") or "IP_V001"
            self.log_finding(f["severity"], pkt_id, "IP", f["message"], f["root_cause"], f.get("offset", -1), f.get("length", -1), rule_id=rid)

    def audit_security(self, pkt_id: int, protocol: str, info: str, payload: Optional[bytes] = None, metadata: Optional[Dict[str, Any]] = None):
        findings = self.logic.audit_security_headers(pkt_id, protocol, info, payload, metadata=metadata)
        for f in findings:
            rid = f.get("rule_id") or f.get("id") or "SEC_V001"
            self.log_finding(f["severity"], pkt_id, f["protocol"], f["message"], f["root_cause"], f.get("offset", -1), f.get("length", -1), rule_id=rid)

    def audit_doip(self, pkt_id: int, src: str, dst: str, payload_type: int, is_activation: bool = False, payload: bytes = b"", metadata: Optional[Dict[str, Any]] = None):
        enriched = dict(metadata or {})

        _DOIP_ROUTING_ACTIVATION_TYPES = {0x0005, 0x0006}
        if payload_type in _DOIP_ROUTING_ACTIVATION_TYPES:
            enriched["action"] = "routing_activated"
        elif payload_type == 0x8001:
            enriched["action"] = "UDS_request"
        else:
            enriched.setdefault("action", f"0x{payload_type:04X}")

        is_diagnostic = (payload_type == 0x8001)
        findings = self.logic.audit_doip(pkt_id, src, dst, payload_type, is_activation, payload, metadata=enriched)
        for f in findings:
            rid = f.get("rule_id") or f.get("id") or "DOIP_V001"
            self.log_finding(f["severity"], pkt_id, "DoIP", f["message"], f["root_cause"], f.get("offset", -1), f.get("length", -1), rule_id=rid)

        if is_diagnostic and payload:
            self.audit_uds(pkt_id, src, dst, "DoIP", payload)

    def audit_uds(self, pkt_id: int, src: str, dst: str, transport: str, payload: bytes, timestamp: float = 0, metadata: Optional[Dict[str, Any]] = None):
        socket_id = f"{src}->{dst}"
        findings = self.logic.audit_uds(pkt_id, socket_id, "ECU", transport, payload, timestamp, metadata=metadata)
        for f in findings:
            rid = f.get("rule_id") or f.get("id") or "UDS_V001"
            self.log_finding(f["severity"], pkt_id, "UDS", f["message"], f["root_cause"], f.get("offset", -1), f.get("length", -1), rule_id=rid)
            if "Session" in f["message"]:
                self._add_timeline_event(pkt_id, timestamp, "DIAG_SESSION", f["message"])

    def audit_xcp(self, pkt_id: int, src: str, dst: str, cmd_byte: int, payload_len: int, metadata: Optional[Dict[str, Any]] = None):
        findings = self.logic.audit_xcp(pkt_id, src, dst, cmd_byte, payload_len, metadata=metadata)
        for f in findings:
            rid = f.get("rule_id") or f.get("id") or "XCP_V001"
            self.log_finding(f["severity"], pkt_id, "XCP", f["message"], f["root_cause"], f.get("offset", -1), f.get("length", -1), rule_id=rid)

    def audit_dlt(self, pkt_id: int, src: str, log_level: int, msg_type: int, metadata: Optional[Dict[str, Any]] = None):
        findings = self.logic.audit_dlt(pkt_id, src, log_level, msg_type, metadata=metadata)
        for f in findings:
            rid = f.get("rule_id") or f.get("id") or "DLT_V001"
            self.log_finding(f["severity"], pkt_id, "DLT", f["message"], f["root_cause"], f.get("offset", -1), f.get("length", -1), rule_id=rid)

    def audit_tls(self, pkt_id: int, src: str, dst: str, version: str, cipher_suite: str, is_alert: bool = False, metadata: Optional[Dict[str, Any]] = None):
        findings = self.logic.audit_tls(pkt_id, src, dst, version, cipher_suite, is_alert, metadata=metadata)
        for f in findings:
            rid = f.get("rule_id") or f.get("id") or "TLS_V001"
            self.log_finding(f["severity"], pkt_id, "TLS", f["message"], f["root_cause"], f.get("offset", -1), f.get("length", -1), rule_id=rid)

    def audit_cicd_pipeline(self, pipeline_path: str):
        cicd_findings = self.cicd_manager.audit_pipeline_file(pipeline_path)
        for f in cicd_findings:
            self.log_finding(f["severity"], 0, "CI/CD", f["message"], f["root_cause"], rule_id=f.get("rule_id", "CICD_V001"))

    def audit_can_timing(self, pkt_id: int, can_id: int, timestamp: float, dlc: int = 8, metadata: Optional[Dict[str, Any]] = None):
        if self.logic.arxml_context and "can_ids" in self.logic.arxml_context:
            if can_id not in self.logic.arxml_context["can_ids"]:
                cid_int = int(can_id) if isinstance(can_id, str) else can_id
                self.log_finding("INFO", pkt_id, "CAN", f"Undefined CAN ID: 0x{cid_int:03X}", "Message not in ARXML database.", rule_id="CAN_V099")

        kb_findings = self.logic.audit_can_timing(pkt_id, can_id, timestamp, dlc=dlc, metadata=metadata)
        for f in kb_findings:
            rid = f.get("rule_id") or f.get("id") or "CAN_V001"
            self.log_finding(f["severity"], pkt_id, f["protocol"], f["message"], f["root_cause"], f.get("offset", -1), f.get("length", -1), rule_id=rid)

    def audit_can(self, pkt_id: int, can_id: int, payload: bytes, metadata: Optional[Dict[str, Any]] = None, timestamp: float = 0):
        # BUG-B8 FIX: pass timestamp through to ExpertLogic.audit_can so that
        # timing-dependent rules receive a real packet time rather than 0.
        findings = self.logic.audit_can(pkt_id, can_id, payload, metadata=metadata, timestamp=timestamp)
        for f in findings:
            rid = f.get("rule_id") or f.get("id") or "CAN_V001"
            self.log_finding(f["severity"], pkt_id, f["protocol"], f["message"], f["root_cause"], f.get("offset", -1), f.get("length", -1), rule_id=rid)

    def audit_lin(self, pkt_id: int, frame_id: int, payload: bytes, metadata: Optional[Dict[str, Any]] = None):
        # BUG-B9 FIX: parameter renamed from can_id to frame_id to match
        # ExpertLogic.audit_lin and all call sites in pcap_reader.
        findings = self.logic.audit_lin(pkt_id, frame_id, payload, metadata=metadata)
        for f in findings:
            rid = f.get("rule_id") or f.get("id") or "LIN_V001"
            self.log_finding(f["severity"], pkt_id, f["protocol"], f["message"], f["root_cause"], f.get("offset", -1), f.get("length", -1), rule_id=rid)

    def audit_flexray(self, pkt_id: int, src: str, dst: str, payload: bytes, metadata: Optional[Dict[str, Any]] = None):
        # BUG-B13 FIX (pcap_reader side): pcap_reader called this as
        # audit_flexray(pkt_id, slot_id, "FLEXRAY", bytes(fr_layer.payload), metadata=...)
        # meaning src=slot_id, dst="FLEXRAY", payload=bytes — that's correct for
        # THIS signature.  ExpertLogic.audit_flexray drops dst and uses src as
        # stream_id, so "FLEXRAY" was silently discarded. No data corruption, but
        # the dst parameter is semantically meaningless — documented here.
        findings = self.logic.audit_flexray(pkt_id, src, payload, metadata=metadata)
        for f in findings:
            rid = f.get("rule_id") or f.get("id") or "FR_V001"
            self.log_finding(f["severity"], pkt_id, f.get("protocol", "FlexRay"), f["message"], f["root_cause"], f.get("offset", -1), f.get("length", -1), rule_id=rid)

        # BUG-B11 FIX: audit_signals expects `data: bytes` (raw CAN/FlexRay
        # payload bytes) but previously received a metadata dict.  The correct
        # payload comes from the `payload` parameter of this method.
        # Also guard against calling with an empty payload — audit_signals
        # short-circuits on empty bytes anyway, but the guard makes intent clear.
        if payload:
            sig_findings = self.logic.audit_signals(pkt_id, src, payload)
            for f in sig_findings:
                rid = f.get("rule_id") or f.get("id") or "SIGNAL_V001"
                self.log_finding(f["severity"], pkt_id, f["protocol"], f["message"], f.get("root_cause", "Signal value out of specification."), rule_id=rid)

        node_name = src
        if any(kw in node_name for kw in ["NM", "Network", "Management"]):
            ts = metadata.get("_timestamp", 0.0) if metadata else 0.0
            self._add_timeline_event(pkt_id, ts, "NETWORK_MGMT", f"NM frame from {node_name}")

    def audit_packet_size(self, pkt_id: int, protocol: str, length: int, src: str):
        if length > self._large_pkt_thresh:
            self.log_finding("INFO", pkt_id, protocol, f"Large Packet ({length}B)", "Exceeds standard MTU threshold.")

    def audit_generic(self, pkt_id: int, protocol: str, metadata: Optional[Dict[str, Any]] = None):
        data = {"pkt_id": pkt_id, **(metadata or {})}
        raw_findings = self.logic.rule_engine.evaluate(protocol, data)
        for f in raw_findings:
            rid = f.get("rule_id") or f.get("id") or "GENERIC"
            self.log_finding(
                severity=f.get("severity", "WARNING"),
                packet_id=pkt_id,
                protocol=protocol,
                message=f.get("message") or f.get("description", "Rule violation"),
                root_cause=str(f.get("root_cause", f.get("params", ""))),
                rule_id=rid
            )

    def audit_ptp(self, pkt_id: int, src: str, timestamp: float, metadata: Optional[Dict[str, Any]] = None):
        findings = self.logic.audit_ptp(pkt_id, src, timestamp, metadata=metadata)
        for f in findings:
            rid = f.get("rule_id") or f.get("id") or "PTP_V001"
            self.log_finding(f["severity"], pkt_id, "PTP", f["message"], f["root_cause"], f.get("offset", -1), f.get("length", -1), rule_id=rid)

    def audit_someip(self, pkt_id: int, src: str, dst: str, service_id: int, method_id: int, msg_type: int, return_code: int, payload_len: int, protocol_version: int = 1, interface_version: int = 1, metadata: Optional[Dict[str, Any]] = None):
        enriched = dict(metadata or {})
        enriched["msg_type"]    = msg_type
        enriched["return_code"] = return_code

        svc_name = self.logic.someip_svc_map.get(service_id, f"0x{service_id:04X}")
        findings = self.logic.audit_someip(pkt_id, src, dst, service_id, method_id, msg_type, return_code, payload_len, protocol_version=protocol_version, interface_version=interface_version, metadata=enriched)
        for f in findings:
            f["protocol"] = f"SOME/IP ({svc_name})"
            rid = f.get("rule_id") or f.get("id") or "SOMEIP_V001"
            self.log_finding(f["severity"], pkt_id, f["protocol"], f["message"], f["root_cause"], f.get("offset", -1), f.get("length", -1), rule_id=rid)

    def audit_someip_sd(self, pkt_id: int, src: str, msg_id: int, msg_type: int, metadata: Optional[Dict[str, Any]] = None):
        findings = self.logic.audit_someip_sd(pkt_id, src, msg_id, msg_type, metadata=metadata)
        for f in findings:
            rid = f.get("rule_id") or f.get("id") or "SOMEIP_V001"
            self.log_finding(f["severity"], pkt_id, "SOMEIP", f["message"], f["root_cause"], f.get("offset", -1), f.get("length", -1), rule_id=rid)

    def calculate_ais(self, total_packets: int) -> int:
        if total_packets <= 0: return 100

        # BUG-B12 FIX: "ERROR" severity was missing from the weights dict.
        # Any ERROR finding was treated as weight=1 (the default from .get()),
        # causing ERROR findings from safety-critical protocols (DoIP, UDS) to
        # be scored the same as INFO, producing an artificially high AIS score
        # even when meaningful protocol violations were present.
        penalty = 0
        severity_weights = {"CRITICAL": 40, "ERROR": 20, "WARNING": 10, "INFO": 1}
        asil_multipliers = {
            "ASIL-D": 2.5, "ASIL-C": 2.0, "ASIL-B": 1.5,
            "ASIL-A": 1.2, "QM": 1.0
        }

        # EA-H09 FIX: Normalize penalty against a floor of 100 packets to prevent
        # small pcap fragments from producing a 0 score immediately.
        # Use a logarithmic dampening for repeated findings of the same type.
        seen = set()
        for f in self.findings:
            w = severity_weights.get(f["severity"], 1)
            key = (f["protocol"], f["message"])
            freq_mult = 1.0 if key not in seen else 0.2
            seen.add(key)
            asil = f.get("asil_impact", "QM")
            asil_mult = asil_multipliers.get(asil, 1.0)
            penalty += (w * asil_mult * freq_mult)

        # Use 100 as the minimum denominator for scoring logic to avoid noise-sensitivity
        # in micro-captures.
        effective_packets = max(100, total_packets)
        capped_penalty = min(penalty, float(effective_packets) * 0.8) # Cap at 80% penalty
        score = 100 * (1 - (capped_penalty / effective_packets))
        return max(5, min(100, int(score)))  # Floor at 5% if there are any findings

    def finalize_analysis(self, timestamp: float) -> None:
        """
        Sweep the underlying logic engine for any state machine violations
        that occurred silently at the end of the capture.
        """
        final_findings = self.logic.finalize_analysis(timestamp)
        for f in final_findings:
            rid = f.get("rule_id") or f.get("id") or "UDS_V001"
            self.log_finding(
                f["severity"], 
                f["packet_id"], 
                f.get("protocol", "UDS"), 
                f["message"], 
                f["root_cause"], 
                rule_id=rid
            )

    def _add_timeline_event(self, pkt_id: int, timestamp: float, event_type: str, message: str):
        self.timeline.append({
            "packet_id": pkt_id,
            "timestamp": timestamp,
            "type": event_type,
            "message": message
        })

    def finalize(self, total_packets: int = 0, last_timestamp: float = 0) -> Dict[str, Any]:
        if total_packets > 0: self.total_packets = total_packets

        # Check for any ECU state machines that timed out silently
        self.finalize_analysis(last_timestamp)

        missing_findings = self.logic.detect_missing_services()
        for mf in missing_findings:
            rid = mf.get("rule_id") or mf.get("id") or "GEN_099"
            self.log_finding(mf["severity"], 0, mf["protocol"], mf["message"], mf["root_cause"], rule_id=rid)

        # BUG-M04 FIX: Pass the set of protocols actually seen so check_timeouts
        # doesn't sweep states for protocols not present in the capture.
        observed_protocols: set = {f["protocol"].split(" ")[0].upper() for f in self.findings}
        observed_protocols.add("GLOBAL")  # always include GLOBAL sweep

        effective_now = last_timestamp if last_timestamp > 0 else (self.timeline[-1]["timestamp"] if self.timeline else 0)
        timeout_findings = self.logic.rule_engine.check_timeouts(
            effective_now + 60.0, 0, {}, active_categories=observed_protocols
        )
        for f in timeout_findings:
            rid = f.get("rule_id") or f.get("id") or "GEN_TIMEOUT"
            self.log_finding(f["severity"], f["packet_id"], f.get("protocol", "Timeout"), f["message"], f["root_cause"], rule_id=rid)

        sorted_findings = sorted(self.findings, key=lambda x: x["packet_id"])
        asil_order = ["ASIL-D", "ASIL-C", "ASIL-B", "ASIL-A", "QM"]
        asil_summary = {level: len([f for f in sorted_findings if f.get("asil_impact") == level]) for level in asil_order}

        ais_denominator = self.total_packets if self.total_packets > 0 else 0

        return {
            "findings": sorted_findings,
            "timeline": sorted(self.timeline, key=lambda x: x["timestamp"]),
            "offending_packets": self.offending_packets,
            "metrics": {
                "ais_score": self.calculate_ais(ais_denominator),
                "highest_asil": next((l for l in asil_order if asil_summary[l] > 0), "QM"),
                "asil_summary": asil_summary,
                "stats": {
                    "critical": len([f for f in self.findings if f["severity"] == "CRITICAL"]),
                    "error":    len([f for f in self.findings if f["severity"] == "ERROR"]),
                    "warning":  len([f for f in self.findings if f["severity"] == "WARNING"]),
                    "info":     len([f for f in self.findings if f["severity"] == "INFO"]),
                    "ecus_affected": len(set([f["ecu"] for f in self.findings if f["ecu"]]))
                }
            }
        }
