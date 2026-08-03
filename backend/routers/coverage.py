from fastapi import APIRouter, UploadFile, File
from backend.tools.coverage_viz.parsers.coverage_xml_parser import CoverageParser
from backend.tools.coverage_viz.visualizer import CoverageVisualizer
from backend.tools.coverage_viz.visualizer import CoverageViz as SignalCoverageViz
from backend.core.session_manager import SessionManager
from backend.core.config import settings as _coverage_cfg

router = APIRouter(prefix="/coverage", tags=["Test Coverage Visualizer"])

@router.get("/status")
async def status():
    return {"status": "ok", "message": "Coverage Visualizer active"}

@router.post("/analyze")
async def analyze_coverage(file: UploadFile = File(...)):
    """
    Accepts a pytest-cov / coverage.py coverage.xml file.
    Returns structurally parsed data along with pre-computed 
    Plotly Treemap JSON and a ranked Gap Analysis table.
    """
    if not file.filename.endswith(".xml"):
        return {"error": "Invalid file format. Please upload a coverage.xml file."}
        
    try:
        raw_bytes = await file.read()
        if len(raw_bytes) > _coverage_cfg.max_upload_mb * 1024 * 1024:
            return {"error": f"File exceeds the {_coverage_cfg.max_upload_mb} MB upload limit."}
        content = raw_bytes.decode("utf-8", errors="replace")
        
        # 1. Parse Raw Data
        parsed_data = CoverageParser.parse_cobertura_xml(content)
        
        # 2. Generate Plotly Viz Data
        treemap_data = CoverageVisualizer.generate_plotly_treemap_data(parsed_data)
        
        # 3. Generate Risk Data
        gaps = CoverageVisualizer.generate_gap_analysis(parsed_data)
        
        return {
            "summary": parsed_data["summary"],
            "treemap": treemap_data,
            "gaps": gaps
        }
    except Exception as e:
        return {"error": str(e)}


@router.post("/asil-gaps")
async def get_asil_gap_analysis(file: UploadFile = File(...)):
    """
    Accepts a coverage.xml file and returns uncovered-line breakdown
    by ISO 26262 ASIL level. Safety-critical modules (braking, motion,
    steering, airbag, ECU control) are tagged ASIL-D by file-path heuristic.
    Files under powertrain/gateway directories are tagged ASIL-B.
    All others default to QM.
    """
    if not file.filename.endswith(".xml"):
        return {"error": "Invalid file format. Please upload a coverage.xml file."}

    try:
        raw_bytes = await file.read()
        if len(raw_bytes) > _coverage_cfg.max_upload_mb * 1024 * 1024:
            return {"error": f"File exceeds the {_coverage_cfg.max_upload_mb} MB upload limit."}
        content = raw_bytes.decode("utf-8", errors="replace")

        parsed_data = CoverageParser.parse_cobertura_xml(content)
        asil_report = CoverageVisualizer.compute_asil_uncovered(parsed_data)

        return {
            "summary": parsed_data["summary"],
            **asil_report,
        }
    except Exception as e:
        return {"error": str(e)}

@router.get("/summary")
async def get_coverage_summary(session_id: str = "default"):
    """
    Returns the signal-level diagnostic coverage heatmap and 
    traceability status for the active session.
    """
    session = SessionManager.get_session(session_id)
    if not session.arxml_catalogue:
        return {"error": "No active ARXML catalogue. Please upload one in the ARXML Manager."}
        
    viz_report = SignalCoverageViz.generate_report(session)
    return viz_report
