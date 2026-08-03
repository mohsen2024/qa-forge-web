import os
import time
from fastapi import APIRouter, HTTPException, BackgroundTasks
from fastapi.responses import FileResponse
from pydantic import BaseModel
from typing import Any, Dict
from backend.core.reporting import ReportingService

router = APIRouter(prefix="/reports", tags=["Reporting Engine"])

class ReportRequest(BaseModel):
    tool_name: str
    data: Dict[str, Any]
    format: str = "pdf" # pdf | html

@router.post("/generate")
async def generate_report(request: ReportRequest):
    """
    Generates a report for a specific tool's findings.
    """
    # BUG-005 FIX: os.popen('date /t') is Windows-only and crashes on Linux/macOS servers.
    # BUG-006 FIX: os.times().elapsed is CPU time and can collide under rapid requests.
    from datetime import datetime
    timestamp = datetime.now().strftime("%Y-%m-%d")
    # Clean up name for filename
    clean_name = request.tool_name.lower().replace(" ", "_")
    
    if request.format == "pdf":
        filename = f"report_{clean_name}_{int(time.time())}.pdf"
        try:
            path = ReportingService.generate_pdf_report(request.tool_name, request.data, filename)
            return {"status": "success", "url": f"/api/reports/download/{filename}", "filename": filename}
        except Exception as e:
            raise HTTPException(status_code=500, detail=str(e))
            
    elif request.format == "html":
        filename = f"report_{clean_name}_{int(time.time())}.html"
        try:
            path = ReportingService.generate_html_report(request.tool_name, request.data, filename)
            return {"status": "success", "url": f"/api/reports/download/{filename}", "filename": filename}
        except Exception as e:
            raise HTTPException(status_code=500, detail=str(e))
    
    else:
        raise HTTPException(status_code=400, detail="Unsupported report format. Use 'pdf' or 'html'.")

@router.get("/download/{filename}")
async def download_report(filename: str):
    path = os.path.join("output", filename)
    if not os.path.exists(path):
        raise HTTPException(status_code=404, detail="Report not found")
    
    return FileResponse(path, filename=filename)
