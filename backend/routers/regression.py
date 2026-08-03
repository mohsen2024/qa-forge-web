from fastapi import APIRouter, UploadFile, File
from backend.tools.regression_builder.test_finder import RegressionBuilder

router = APIRouter(prefix="/regression", tags=["Regression Suite Builder"])

@router.get("/status")
async def status():
    return {"status": "ok", "message": "Regression Suite Builder active"}

@router.post("/analyze")
async def analyze_regression_file(file: UploadFile = File(...)):
    """
    Receives an arbitrary python .py testing file.
    Streams it entirely through our static AST compiler safely.
    Returns the organized dictionary graph showing suites and coverage maps.
    """
    if not file.filename.endswith(".py"):
        return {"error": "Invalid file format. Please upload a Python file (.py)."}
        
    try:
        raw_bytes = await file.read()
        content = raw_bytes.decode("utf-8", errors="replace")
        
        result = RegressionBuilder.analyze_test_file(content, filename=file.filename)
        
        if "error" in result:
            return {"error": result["error"]}
            
        return result
        
    except Exception as e:
        return {"error": str(e)}
