import time
from typing import List, Dict, Any, Optional
from pydantic import BaseModel, Field

class TraceEntry(BaseModel):
    trace_id: str
    source_tool: str
    requirement_ref: Optional[str] = None
    arxml_element: Optional[str] = None
    pcap_frame_range: Optional[List[int]] = None
    test_case_id: Optional[str] = None
    severity: str # CRITICAL/HIGH/MEDIUM/LOW
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    timestamp: float = Field(default_factory=time.time)
    metadata: Dict[str, Any] = Field(default_factory=dict)
    security: bool = False
    threat_model_ref: Optional[str] = None

class TraceabilityManager:
    """
    Unified manager for the QA Forge Traceability Matrix.
    Stores and retrieves cross-tool findings with a standards-compliant envelope.
    """
    _instance = None
    
    def __new__(cls):
        if cls._instance is None:
            cls._instance = super(TraceabilityManager, cls).__new__(cls)
            cls._instance.matrix = []
        return cls._instance

    def add_entry(self, entry: TraceEntry):
        """Add a new finding to the global matrix."""
        self.matrix.append(entry)

    def get_matrix(self) -> List[TraceEntry]:
        """Returns the full live traceability matrix."""
        return self.matrix

    def clear(self):
        """Reset the matrix (useful for new sessions)."""
        self.matrix = []

    def get_coverage_gaps(self) -> Dict[str, List[str]]:
        """
        Identifies gaps in coverage:
        - Requirements with no test case
        - Signals with no PCAP observation
        - Anomalies with no fix recommendation
        """
        # This will be populated as more metadata is added to the matrix
        gaps = {
            "requirements": [],
            "signals": [],
            "anomalies": []
        }
        return gaps
