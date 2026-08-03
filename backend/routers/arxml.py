import os
import time
from fastapi import APIRouter, UploadFile, File
from backend.tools.arxml_fibex.signal_decoder import ArxmlAnalyzer
from backend.core.session_manager import SessionManager
from backend.core.config import settings as _arxml_cfg

router = APIRouter(prefix="/arxml", tags=["ARXML/FIBEX Analyzer"])

@router.get("/status")
async def status():
    return {"status": "ok", "message": "ARXML/FIBEX Analyzer active"}

@router.post("/analyze")
async def analyze_arxml(file: UploadFile = File(...)):
    """
    Accepts an AUTOSAR Database file (.arxml, .xml, .dbc fallback).
    Parses the internal physical network structure into a JSON graph payload for visualization.
    """
    if not file.filename.endswith((".arxml", ".xml")):
        return {"error": "Invalid file format. Please upload an AUTOSAR .arxml or .xml database file."}
        
    temp_filepath = os.path.join("uploads", f"temp_{int(time.time())}_{file.filename}")
    
    try:
        # Commit to disk (ARXML files can exceed normal memory limits)
        raw_bytes = await file.read()
        if len(raw_bytes) > _arxml_cfg.max_upload_mb * 1024 * 1024:
            return {"error": f"File exceeds the {_arxml_cfg.max_upload_mb} MB upload limit."}
        with open(temp_filepath, "wb") as f:
            f.write(raw_bytes)
            
        # Parse logic
        result = ArxmlAnalyzer.analyze_arxml(temp_filepath)
        
        # Store in session for cross-tool access (e.g. PCAP)
        session = SessionManager.get_session()
        session.arxml_catalogue = result
        session.arxml_catalogue["filepath"] = temp_filepath
        
        return result
        
    except Exception as e:
        return {"error": str(e)}
    finally:
        # On success the session.arxml_catalogue['filepath'] points to this file
        # so other tools can read it. Only delete if the session does NOT hold a reference.
        session_has_ref = False
        try:
            session = SessionManager.get_session()
            catalogue = getattr(session, 'arxml_catalogue', None)
            if catalogue and catalogue.get('filepath') == temp_filepath:
                session_has_ref = True
        except Exception:
            pass
        if not session_has_ref and os.path.exists(temp_filepath):
            try:
                os.remove(temp_filepath)
            except OSError:
                pass
