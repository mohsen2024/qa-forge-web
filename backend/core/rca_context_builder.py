import math
from typing import List, Dict, Any

class RcaContextBuilder:
    """
    Expert Context Builder for Automotive RCA.
    Enforces a token budget, prioritizes safety-critical (ASIL-D) findings,
    and prevents model hallucination through strict framing.
    """
    
    # Heuristic: 1 token ~= 2 characters for dense technical/JSON text
    TOKEN_LIMIT = 8000
    CHAR_LIMIT = TOKEN_LIMIT * 2
    
    @classmethod
    def build_context(cls, summary: Dict[str, Any], findings: List[Dict[str, Any]], packets: List[Dict[str, Any]]) -> Dict[str, str]:
        """
        Builds the structured text for the RCA prompt while staying within budget.
        """
        
        # 1. Prioritize findings by ASIL level
        asil_priority = {"ASIL-D": 0, "ASIL-C": 1, "ASIL-B": 2, "ASIL-A": 3, "QM": 4}
        sorted_findings = sorted(findings, key=lambda x: asil_priority.get(x.get("asil_impact", "QM"), 5))
        
        # 2. Build ASIL Summary Context
        asil_summary = summary.get("asil_summary", {})
        highest_asil = summary.get("highest_asil", "QM")
        asil_ctx_lines = [f"Highest Impact: {highest_asil}"]
        for level, count in asil_summary.items():
            if count > 0:
                asil_ctx_lines.append(f"- {level}: {count} violation(s)")
        asil_context = "\n".join(asil_ctx_lines)

        # 3. Build Findings String with budget tracking
        findings_lines = []
        current_chars = 0
        included_packet_ids = set()
        
        for f in sorted_findings:
            line = f"- [{f.get('severity')}] {f.get('asil_impact', 'QM')} | {f.get('protocol')}: {f.get('message')} (Ref Packet: #{f.get('packet_id')})"
            if current_chars + len(line) > (cls.CHAR_LIMIT * 0.4): # Allocate 40% to findings summary
                break
            findings_lines.append(line)
            current_chars += len(line)
            if f.get("packet_id"):
                included_packet_ids.add(f.get("packet_id"))

        findings_str = "\n".join(findings_lines)
        
        # 4. Build Packet Traces with remaining budget
        # We prioritize packets referenced by high-asil findings
        # BUG-015 FIX: p.get("id") returns None for packets without an id field.
        # A None→packet entry in the map causes the wrong packet's fields to be
        # injected into the LLM prompt when any finding has packet_id=None.
        packet_map = {p["id"]: p for p in packets if p.get("id") is not None}
        
        # Fill traces starting with packets from findings, then others if budget remains
        ordered_packet_ids = []
        # First: packets linked to included findings
        for pid in included_packet_ids:
            if pid in packet_map: ordered_packet_ids.append(pid)
        
        # Then: fill with other packets in order until budget is reached
        for p in packets:
            pid = p.get("id")
            if pid is not None and pid not in included_packet_ids:
                ordered_packet_ids.append(pid)

        packets_lines = []
        remaining_chars = cls.CHAR_LIMIT - current_chars - len(asil_context) - 1000 # Buffer
        
        for pid in ordered_packet_ids:
            if pid not in packet_map:
                continue
            p = packet_map[pid]
            p_header = f"\n[Packet #{p.get('id')}] {p.get('protocol')} | {p.get('src_ip') or p.get('src_mac')} -> {p.get('dst_ip') or p.get('dst_mac')} | {p.get('info')}\n"
            p_body_lines = []
            if p.get('fields'):
                for layer, attrs in p.get('fields').items():
                    filtered = {k: v for k, v in attrs.items() if not k.startswith('_')}
                    p_body_lines.append(f"  - {layer}: {filtered}")
            
            p_full = p_header + "\n".join(p_body_lines)
            if len(p_full) > remaining_chars:
                break
                
            packets_lines.append(p_full)
            remaining_chars -= len(p_full)

        packets_str = "\n".join(packets_lines)
        
        return {
            "findings_str": findings_str,
            "packets_str": packets_str,
            "asil_context": asil_context
        }
