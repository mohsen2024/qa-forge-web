from fastapi import APIRouter, UploadFile, File
from backend.tools.cicd_analyzer.pipeline_linter import CicdLinter

router = APIRouter(prefix="/cicd", tags=["CI/CD Pipeline Analyzer"])

@router.get("/status")
async def status():
    return {"status": "ok", "message": "CI/CD Pipeline Analyzer active"}

@router.post("/analyze")
async def analyze_pipeline(file: UploadFile = File(...)):
    """
    Accepts raw .yml or .yaml CI templates.
    Generates a security audit and structural JSON graph representing
    the GitHub Action / GitLab CI file.
    """
    if not file.filename.endswith((".yml", ".yaml")):
        return {"error": "Invalid file format. Please upload a YAML pipeline configuration (.yml or .yaml)."}
        
    try:
        raw_bytes = await file.read()
        content = raw_bytes.decode("utf-8", errors="replace")
        
        # Deep PyYAML scan
        result = CicdLinter.analyze_pipeline(content)
        
        if "error" in result:
            return {"error": result["error"]}
            
        return result
        
    except Exception as e:
        return {"error": str(e)}
