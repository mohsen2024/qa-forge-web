import os
import json
import asyncio
from typing import List, Dict, Any, Optional
from mcp.server.fastmcp import FastMCP

# Core imports
from backend.core.traceability_manager import TraceabilityManager, TraceEntry
from backend.tools.automotive_pcap.pcap_reader import PcapAnalyzer
from backend.tools.arxml_fibex.signal_decoder import ArxmlAnalyzer
from backend.tools.log_anomaly.detector import LogAnomalyDetector
from backend.tools.ai.ollama_manager import TestGenerator
from backend.tools.regression_builder.regression_manager import RegressionSuite
from backend.tools.coverage_viz.visualizer import CoverageViz
from backend.tools.automotive_qa_pipeline import AutomotiveQAPipeline

# Initialize MCP Server
mcp = FastMCP("QA Forge Expert Server")
trace_mgr = TraceabilityManager()

# --- Unified Session Context ---
class QASession:
    def __init__(self, session_id: str):
        self.session_id = session_id
        self.arxml_catalogue = None
        self.pcap_anomalies = []
        self.log_incidents = []
        self.coverage_matrix = {}

# Global session cache
_sessions: Dict[str, QASession] = {}

def get_session(session_id: str) -> QASession:
    if session_id not in _sessions:
        _sessions[session_id] = QASession(session_id)
    return _sessions[session_id]

# --- MCP Tools ---

@mcp.tool()
async def arxml_explorer(arxml_path: str, session_id: str = "default") -> str:
    """
    ARXML & FIBEX Explorer: Parses AUTOSAR system descriptions.
    Extracts frame, PDU, and signal layouts.
    """
    # Placeholder for Tool 3 implementation
    session = get_session(session_id)
    result = ArxmlAnalyzer.analyze_arxml(arxml_path)
    session.arxml_catalogue = result
    
    # Traceability entry
    trace_mgr.add_entry(TraceEntry(
        trace_id=f"ARXML-{int(time.time())}",
        source_tool="ARXML_Explorer",
        arxml_element=arxml_path,
        severity="INFO"
    ))
    
    return json.dumps(result, indent=2)

@mcp.tool()
async def pcap_analyser(pcap_path: str, session_id: str = "default", dry_run: bool = False) -> str:
    """
    PCAP Expert Analyser: Performs L2-L7 deep-packet inspection (CAN, SOME/IP, DoIP).
    Maps raw bytes to named signals if an ARXML/FIBEX catalogue is present in the session.
    """
    session = get_session(session_id)
    result = PcapAnalyzer.analyze_pcap(pcap_path, arxml_data=session.arxml_catalogue)
    
    if not dry_run:
        session.pcap_anomalies = result.get("findings", [])
        for f in session.pcap_anomalies:
            trace_mgr.add_entry(TraceEntry(
                trace_id=f"PCAP-{f['id']}",
                source_tool="PCAP_Analyser",
                pcap_frame_range=[f["packet_id"]],
                severity=f["severity"],
                confidence=0.9 # Default for rule-based engine
            ))
            
    return json.dumps(result, indent=2)

@mcp.tool()
async def log_anomaly_engine(log_paths: List[str], session_id: str = "default") -> str:
    """
    Log Anomaly Engine: Entropy-based risk scoring across ECU traces.
    Groups anomalies into correlated incident windows.
    """
    # Placeholder for Tool 2 implementation
    session = get_session(session_id)
    # TODO: Implement multi-path analysis
    result = LogAnomalyDetector.analyze_logs([{"name": os.path.basename(p), "content": open(p).read()} for p in log_paths if os.path.exists(p)])
    session.log_incidents = result.get("incidents", [])
    
    return json.dumps(result, indent=2)

@mcp.tool()
async def ai_test_gen(requirements_path: str, session_id: str = "default") -> str:
    """
    AI Test Gen: Requirement-driven and standards-aware test case generation (ISO 29119).
    Consumes anomalies and signal catalogues from the current session.
    """
    # Placeholder for Tool 4 implementation
    session = get_session(session_id)
    result = await TestGenerator.generate_from_session(session, requirements_path)
    return json.dumps(result, indent=2)
    
@mcp.tool()
async def automotive_qa_pipeline(arxml_path: str, pcap_path: str, log_paths: List[str], requirements: str, session_id: str = "default") -> str:
    """
    Automotive QA Pipeline: Coordinates all tools for a full end-to-end diagnostic audit.
    ARXML -> PCAP -> Log -> AI Test Gen -> Regression -> Coverage Viz.
    """
    pipeline = AutomotiveQAPipeline(session_id=session_id)
    result = await pipeline.run_full_audit(arxml_path, pcap_path, log_paths, requirements)
    return json.dumps(result, indent=2)

@mcp.resource("qa_forge://coverage_matrix")
def get_coverage_matrix() -> str:
    """
    Returns the live traceability and coverage matrix for the active session.
    """
    matrix = trace_mgr.get_matrix()
    return json.dumps([e.dict() for e in matrix], indent=2)

if __name__ == "__main__":
    import sys
    import time
    mcp.run()
