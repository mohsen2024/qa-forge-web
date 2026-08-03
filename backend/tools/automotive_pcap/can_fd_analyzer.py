from typing import List, Dict, Any, Optional

class CANFDAnalyzer:
    """
    Specialized Auditor for CAN-FD (Flexible Data-rate) frames.
    Detects padding violations and BRS (Bit Rate Switch) anomalies.
    """
    def __init__(self, rules: Dict[str, Any] = None, max_size_bytes: int = 1500):
        self.rules = rules or {}
        # ISO 15765-2: Default padding is 0xCC
        self.expected_padding = [0xCC, 0x55]
        self.max_size_bytes = max_size_bytes

    def audit_frame(self, pkt_id: int, can_id: int, payload: bytes, brs: bool = True) -> List[Dict[str, Any]]:
        findings = []
        
        # 1. Padding Check for 64-byte frames
        # ISO-TP requires padding to reach fixed lengths (8, 12, 16, 20, 24, 32, 48, 64)
        if len(payload) == 64 and len(payload) <= self.max_size_bytes:
             # Check the last 4 bytes for 0x00 instead of 0xCC
             last_bytes = payload[-4:]
             if any(b == 0x00 for b in last_bytes):
                 findings.append({
                     "severity": "WARNING",
                     "pkt_id": pkt_id,
                     "protocol": "CAN-FD",
                     "message": "ISO-TP Padding Violation",
                     "root_cause": f"CAN ID 0x{can_id:03X} uses 0x00 for padding. ISO 15765-2 requires 0xCC or 0x55."
                 })

        # 2. BRS Audit
        # High speed CAN-FD usually should have BRS=True
        if not brs and len(payload) > 8:
             findings.append({
                 "severity": "INFO",
                 "pkt_id": pkt_id,
                 "protocol": "CAN-FD",
                 "message": "BRS Bit Not Set",
                 "root_cause": "Bit Rate Switch is disabled for a large payload. This may impact bus load."
             })

        return findings
