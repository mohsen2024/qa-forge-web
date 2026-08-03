from fastapi import APIRouter, UploadFile, File
from backend.tools.cicd_analyzer.pipeline_linter import CicdLinter

router = APIRouter(prefix="/pipeline", tags=["Pipeline Analyzer"])

@router.get("/status")
async def status():
    return {"status": "ok", "message": "CI/CD Pipeline Analyzer active"}

@router.post("/analyze")
async def analyze_pipeline(file: UploadFile = File(...)):
    """
    Accepts a YAML pipeline config file (.yml or .yaml).
    Heuristically scans for structural and security anti-patterns.
    """
    if not file.filename.endswith((".yml", ".yaml")):
        return {"error": "Invalid file format. Please upload a YAML pipeline file (.yml or .yaml)."}
        
    try:
        raw_bytes = await file.read()
        content = raw_bytes.decode("utf-8", errors="replace")
        
        result = CicdLinter.analyze_pipeline(content)
        return result
        
    except Exception as e:
        return {"error": str(e)}
