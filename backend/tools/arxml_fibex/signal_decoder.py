import os
import re
from lxml import etree
from typing import Dict, Any, List, Optional
import logging

class ArxmlAnalyzer:
    """
    Enhanced AUTOSAR & FIBEX Parser (ISO-26262 & ASPICE-aligned).
    Supports R4.0 to R23-11 versions and provides deep semantic/security auditing.
    """
    
    @staticmethod
    def analyze_arxml(filepath: str) -> Dict[str, Any]:
        """
        Parses an ARXML/FIBEX file and performs architectural integrity checks.
        Returns a rich signal catalogue + compliance/security findings.
        """
        if not os.path.exists(filepath):
            raise FileNotFoundError(f"Database file not found: {filepath}")

        try:
            tree = etree.parse(filepath)
            root = tree.getroot()
            
            # 1. Schema Version Detection
            ns = root.nsmap.get(None, "")
            version_match = re.search(r"schema/r(\d+[\-\.\d]+)", ns)
            version = version_match.group(1) if version_match else "unknown"
            
            is_fibex = "fibex" in ns.lower() or "FIBEX" in etree.tostring(root).decode()[:500]
            
            # 2. Extract Data (Frames, PDUs, Signals)
            pdus, someip_services = ArxmlAnalyzer._extract_network_layout(root, is_fibex)
            
            # 3. Semantic & Security Auditing
            findings, compliance_score = ArxmlAnalyzer._perform_audit(root, pdus, version)
            
            # 4. Result Envelope
            return {
                "version": version,
                "is_fibex": is_fibex,
                "summary": {
                    "total_frames": len(pdus),
                    "total_signals": sum(len(p['signals']) for p in pdus),
                    "discovery_count": len(someip_services),
                    "compliance_score": compliance_score
                },
                "network_nodes": pdus,
                "someip_services": someip_services,
                "findings": findings,
                "signal_catalogue": ArxmlAnalyzer._flatten_to_catalogue(pdus)
            }
            
        except Exception as e:
            raise ValueError(f"ARXML Analysis Failed: {str(e)}")

    @staticmethod
    def _extract_network_layout(root, is_fibex: bool) -> tuple:
        """Core extraction logic for Frames, PDUs, and Signals."""
        pdus_data = []
        can_id_map = {}
        
        # Mapping for IDs (Common to ARXML and FIBEX structures) using separate searches to avoid XPath OR issues
        triggerings = root.xpath("//*[local-name()='CAN-FRAME-TRIGGERING']") + root.xpath("//*[local-name()='FRAME-TRIGGERING']")
        for trig in triggerings:
            ref = trig.xpath(".//*[local-name()='FRAME-REF']")[0].text if trig.xpath(".//*[local-name()='FRAME-REF']") else ""
            id_elem = trig.xpath("*[local-name()='IDENTIFIER']") or trig.xpath("*[local-name()='ID']")
            id_elem = id_elem[0] if id_elem else None
            if ref and id_elem is not None:
                can_id_map[ref.split('/')[-1]] = int(id_elem.text)

        # SOME/IP remains same as current implementation but with better guarding
        someip_services = []
        deployments = root.xpath("//*[local-name()='SOMEIP-SERVICE-INTERFACE-DEPLOYMENT']")
        for dep in deployments:
            svc_id_nodes = dep.xpath("*[local-name()='SERVICE-ID']")
            svc_id = svc_id_nodes[0] if svc_id_nodes else None
            name_nodes = dep.xpath("*[local-name()='SHORT-NAME']")
            name = name_nodes[0] if name_nodes else None
            if svc_id is not None and name is not None:
                methods = []
                for m_dep in dep.xpath(".//*[local-name()='SOMEIP-METHOD-DEPLOYMENT']"):
                    m_id_nodes = m_dep.xpath("*[local-name()='METHOD-ID']")
                    m_id = m_id_nodes[0] if m_id_nodes else None
                    m_name_nodes = m_dep.xpath("*[local-name()='SHORT-NAME']")
                    m_name = m_name_nodes[0] if m_name_nodes else None
                    if m_id is not None and m_name is not None:
                        methods.append({"name": m_name.text, "id": int(m_id.text)})
                someip_services.append({"name": name.text, "service_id": int(svc_id.text), "methods": methods})

        # PDU / Frame traversal using separate searches
        pdu_nodes = root.xpath("//*[local-name()='I-SIGNAL-I-PDU']") + root.xpath("//*[local-name()='FRAME']") + root.xpath("//*[local-name()='PDU']")
        for p_node in pdu_nodes:
            p_name_nodes = p_node.xpath("*[local-name()='SHORT-NAME']")
            p_name = p_name_nodes[0].text if p_name_nodes else "Unnamed_PDU"
            p_len_nodes = p_node.xpath("*[local-name()='LENGTH']") or p_node.xpath("*[local-name()='BYTE-LENGTH']")
            p_len = int(p_len_nodes[0].text if p_len_nodes else 0)
            
            signals = []
            mappings = p_node.xpath(".//*[local-name()='I-SIGNAL-TO-I-PDU-MAPPING']") + p_node.xpath(".//*[local-name()='SIGNAL-INSTANCE']")
            for mapping in mappings:
                s_name_nodes = mapping.xpath("*[local-name()='SHORT-NAME']")
                s_name = s_name_nodes[0].text if s_name_nodes else "Unknown_Signal"
                start_nodes = mapping.xpath("*[local-name()='START-POSITION']") or mapping.xpath("*[local-name()='BIT-POSITION']")
                start = int(start_nodes[0].text if start_nodes else 0)
                
                # Extended FIBEX/ARXML attributes
                bit_len_nodes = mapping.xpath("*[local-name()='LENGTH']") or mapping.xpath(".//*[local-name()='BIT-LENGTH']")
                bit_len = int(bit_len_nodes[0].text if bit_len_nodes else 8)
                order_nodes = mapping.xpath(".//*[local-name()='BYTE-ORDER']")
                order = order_nodes[0].text if order_nodes else "MostSignificantByteFirst"
                
                signals.append({
                    "name": s_name,
                    "start_bit": start,
                    "bit_length": bit_len,
                    "byte_order": "BigEndian" if "Most" in order else "LittleEndian",
                    "id": s_name
                })
            
            pdus_data.append({
                "name": p_name,
                "byte_length": p_len,
                "can_id": can_id_map.get(p_name),
                "signals": sorted(signals, key=lambda x: x["start_bit"])
            })
            
        return pdus_data, someip_services

    @staticmethod
    def _perform_audit(root, pdus, version: str) -> tuple:
        """Semantic consistency and security checks."""
        findings = []
        deductions = 0
        
        # Check 1: Overlapping Signals in PDUs
        for pdu in pdus:
            occupied_bits = set()
            for sig in pdu["signals"]:
                bits = range(sig["start_bit"], sig["start_bit"] + sig["bit_length"])
                for b in bits:
                    if b in occupied_bits:
                        findings.append({
                            "severity": "HIGH",
                            "type": "SEMANTIC",
                            "message": f"Signal overlap in PDU '{pdu['name']}': bit {b} used by multiple signals.",
                            "rule_id": "ARXML_V001"
                        })
                        deductions += 10
                        break
                    occupied_bits.add(b)

        # Check 2: Version deprecation
        if version.startswith("r4.0") or version.startswith("r3"):
            findings.append({
                "severity": "LOW",
                "type": "COMPLIANCE",
                "message": f"AUTOSAR version {version} is deprecated. Migration to R19-11+ recommended.",
                "rule_id": "ARXML_V005"
            })
            deductions += 2

        # Check 3: Security - ComSecOC missing on critical signals
        critical_keywords = ["Brake", "Steer", "ASIL", "Powertrain", "Speed"]
        for pdu in pdus:
            is_critical = any(kw.lower() in pdu["name"].lower() for kw in critical_keywords)
            if is_critical:
                secoc_exists = False
                secoc_nodes = root.xpath("//*[local-name()='SEC-OC-I-PDU']") + root.xpath("//*[local-name()='SEC-OC-PDU']")
                for node in secoc_nodes:
                    sn_nodes = node.xpath("*[local-name()='SHORT-NAME']")
                    sn = sn_nodes[0].text if sn_nodes else None
                    if sn == pdu['name']:
                        secoc_exists = True
                        break
                if not secoc_exists:
                    findings.append({
                        "severity": "MEDIUM",
                        "type": "SECURITY",
                        "message": f"PDU '{pdu['name']}' identified as safety-critical but lacks ComSecOC protection.",
                        "rule_id": "SEC_V008",
                        "security": True,
                        "threat_model_ref": "STRIDE:Tampering"
                    })
                    deductions += 15

        # Check 4: Missing Admin Data
        if not root.xpath("//*[local-name()='ADMIN-DATA']"):
             findings.append({
                "severity": "LOW",
                "type": "COMPLIANCE",
                "message": "Missing mandatory ADMIN-DATA fields in root element.",
                "rule_id": "ARXML_V010"
            })
             deductions += 5

        score = max(0, 100 - deductions)
        return findings, score

    @staticmethod
    def _flatten_to_catalogue(pdus) -> List[Dict[str, Any]]:
        """Exports a flat list of signals for the PCAP decoder."""
        catalogue = []
        for pdu in pdus:
            for sig in pdu["signals"]:
                catalogue.append({
                    "name": sig["name"],
                    "pdu": pdu["name"],
                    "can_id": pdu["can_id"],
                    "start_bit": sig["start_bit"],
                    "bit_length": sig["bit_length"],
                    "byte_order": sig["byte_order"],
                    "factor": 1.0, # TODO: Extract from COMPU-METHOD
                    "offset": 0.0,
                    "unit": "raw"
                })
        return catalogue
