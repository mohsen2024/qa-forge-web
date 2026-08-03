import os
import re
import time
import json
import asyncio
import logging
from queue import Queue
from typing import Optional
from fastapi import APIRouter, UploadFile, File
import aiofiles
from backend.tools.automotive_pcap.pcap_reader import PcapAnalyzer
from backend.tools.arxml_fibex.signal_decoder import ArxmlAnalyzer
from backend.core.session_manager import SessionManager
from backend.core.prompts import PromptLibrary
from backend.core.config import settings

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/pcap", tags=["Automotive PCAP Analyzer"])

# BUG-C04 FIX: Filename sanitisation — only allow safe characters.
_SAFE_FILENAME_RE = re.compile(r"[^a-zA-Z0-9_. -]")


def _sanitize_filename(raw: str) -> str:
    """Strip path traversal components and non-safe characters from a filename."""
    # Take only the basename, strip null bytes, normalise separators.
    name = os.path.basename(raw.replace("\\", "/").replace("\x00", ""))
    name = _SAFE_FILENAME_RE.sub("_", name)
    # Ensure it cannot be empty
    return name or "upload"


@router.get("/status")
async def status():
    return {"status": "ok", "message": "Automotive PCAP Analyzer active"}

@router.post("/analyze")
async def analyze_pcap(file: UploadFile = File(...), arxml_file: Optional[UploadFile] = File(None)):
    logger.debug("Received /analyze request for filename='%s'", file.filename)
    if not file.filename.endswith((".pcap", ".pcapng")):
        return {"error": "Invalid file format. Please upload a .pcap or .pcapng network capture file."}

    # BUG-C04 FIX: Sanitise filename before use in filesystem paths.
    safe_filename = _sanitize_filename(file.filename)
    temp_filepath = os.path.join("uploads", f"temp_{int(time.time())}_{safe_filename}")
    arxml_filepath = None
    arxml_data = None

    if arxml_file and getattr(arxml_file, "filename", "") != "":
        safe_arxml = _sanitize_filename(arxml_file.filename)
        arxml_filepath = os.path.join("uploads", f"temp_arxml_{int(time.time())}_{safe_arxml}")
    
    try:
        # Write to temporary file for scapy aiofiles
        raw_bytes = await file.read()
        if len(raw_bytes) > settings.max_upload_mb * 1024 * 1024:
            return {"error": f"File exceeds the {settings.max_upload_mb} MB upload limit."}
        async with aiofiles.open(temp_filepath, "wb") as f:
            await f.write(raw_bytes)
            
        if arxml_filepath:
            adb = await arxml_file.read()
            async with aiofiles.open(arxml_filepath, "wb") as af:
                await af.write(adb)
            # Pass the full analysis dict, not just network_nodes
            arxml_data = ArxmlAnalyzer.analyze_arxml(arxml_filepath)
        elif SessionManager.get_session().arxml_catalogue:
            # Fallback to session cache
            arxml_data = SessionManager.get_session().arxml_catalogue

        # Parse using our engine - increased limit to support larger demo captures
        result = await asyncio.to_thread(PcapAnalyzer.analyze_pcap, temp_filepath, max_packets=4000, arxml_data=arxml_data)
        
        pkts = len(result.get("packets", []))
        findings = len(result.get("findings", []))
        logger.debug("Analysis complete. Found %d packets and %d findings.", pkts, findings)
        
        return result
        
    except Exception as e:
        logger.error("/analyze failed: %s", str(e))
        return {"error": str(e)}
    finally:
        # Cleanup temp files
        if os.path.exists(temp_filepath):
            os.remove(temp_filepath)
        if arxml_filepath and os.path.exists(arxml_filepath):
            os.remove(arxml_filepath)

@router.post("/ai-audit")
async def generate_ai_audit(payload: dict):
    from backend.core.llm_client import get_llm_client, OllamaClient
    from backend.core.config import settings as app_settings
    
    findings_count = len(payload.get("findings", []))
    logger.debug("Received /ai-audit request with %d findings", findings_count)
    
    findings = payload.get("findings", [])
    summary = payload.get("summary", {})
    packets = payload.get("packets", [])
    
    if not findings:
        return {"insight": "No anomalies were detected in the primary rule-based scan. The system appears stable."}
        
    try:
        llm = get_llm_client(app_settings)

        # Use the specialized qa-audit-expert model for Ollama if available
        model_override = None
        if isinstance(llm, OllamaClient):
            available = llm.list_models()
            if any("qa-audit-expert" in m for m in available):
                model_override = "qa-audit-expert"

        # --- Phase B: Token Budgeted Context Building ---
        from backend.core.rca_context_builder import RcaContextBuilder
        ctx = RcaContextBuilder.build_context(summary, findings, packets)
        # BUG-H06 FIX: _build_rca_prompt was never defined here — use PromptLibrary.
        prompt = PromptLibrary.build_rca_prompt(
            summary, ctx["findings_str"], ctx["packets_str"], asil_context=ctx["asil_context"]
        )

        system = PromptLibrary.RCA_SYSTEM

        # RCA can take a while — give it a generous timeout
        insight = llm.complete(prompt, system=system, model_override=model_override, timeout=360)
        logger.debug("/ai-audit successful. Insight length=%d", len(insight))
        return {"insight": insight}
        
    except Exception as e:
        logger.error("/ai-audit failed: %s", str(e))
        return {"error": f"AI RCA Failed: {str(e)}"}


@router.post("/ai-audit-stream")
async def generate_ai_audit_stream(payload: dict):
    """
    Streaming SSE version of /ai-audit. 
    Yields tokens as they are generated so the UI can show progressive output
    instead of a blank loading spinner for the full inference time.
    """
    from fastapi.responses import StreamingResponse
    from backend.core.llm_client import get_llm_client, OllamaClient
    from backend.core.config import settings as app_settings
    import json as _json

    findings = payload.get("findings", [])
    summary = payload.get("summary", {})
    packets = payload.get("packets", [])
    
    logger.debug("Starting /ai-audit-stream with %d findings", len(findings))

    if not findings:
        async def _trivial():
            yield "data: " + _json.dumps({"token": "No anomalies were detected. The system appears stable.", "done": True}) + "\n\n"
        return StreamingResponse(_trivial(), media_type="text/event-stream")

    llm = get_llm_client(app_settings)
    model_override = None
    if isinstance(llm, OllamaClient):
        available = llm.list_models()
        if any("qa-audit-expert" in m for m in available):
            model_override = "qa-audit-expert"

    # BUG-C03 FIX: Use an async generator with a background thread + Queue so the
    # Uvicorn event loop is never blocked during the (up to 360-second) LLM call.
    async def _stream_gen():
        import threading
        from queue import Queue
        q: Queue = Queue()
        _SENTINEL = object()

        def _worker():
            try:
                from backend.core.rca_context_builder import RcaContextBuilder
                ctx = RcaContextBuilder.build_context(summary, findings, packets)
                prompt = PromptLibrary.build_rca_prompt(
                    summary, ctx["findings_str"], ctx["packets_str"],
                    asil_context=ctx["asil_context"]
                )
                system = PromptLibrary.RCA_SYSTEM

                if isinstance(llm, OllamaClient):
                    for chunk in llm.complete_stream(
                        prompt, system=system, model_override=model_override, timeout=360
                    ):
                        q.put({"token": chunk, "done": False})
                else:
                    result = llm.complete(prompt, system=system)
                    q.put({"token": result, "done": False})

                q.put({"token": "", "done": True})
            except Exception as exc:
                q.put({"error": f"AI RCA Stream Failed: {exc}", "done": True})
            finally:
                q.put(_SENTINEL)

        thread = threading.Thread(target=_worker, daemon=True)
        thread.start()

        loop = asyncio.get_event_loop()
        while True:
            item = await loop.run_in_executor(None, q.get)
            if item is _SENTINEL:
                break
            yield "data: " + _json.dumps(item) + "\n\n"

    return StreamingResponse(_stream_gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@router.post("/analyze-full-stack")
async def analyze_full_stack(
    pcap_file: UploadFile = File(...), 
    arxml_file: Optional[UploadFile] = File(None),
    cicd_file: Optional[UploadFile] = File(None)
):
    """
    Combined analysis of network captures (PCAP) and software update pipelines (YAML).
    Ensures full ISO-21434 compliance reporting.
    """
    if not pcap_file.filename.endswith((".pcap", ".pcapng")):
        return {"error": "Invalid PCAP format."}
        
    pcap_temp = os.path.join("uploads", f"full_{int(time.time())}_{pcap_file.filename}")
    arxml_temp = None
    cicd_temp = None
    
    try:
        # 1. Save PCAP
        p_bytes = await pcap_file.read()
        async with aiofiles.open(pcap_temp, "wb") as f:
            await f.write(p_bytes)
            
        # 2. Save ARXML if present
        arxml_data = None
        if arxml_file and arxml_file.filename != "":
            arxml_temp = os.path.join("uploads", f"full_arxml_{int(time.time())}_{arxml_file.filename}")
            a_bytes = await arxml_file.read()
            async with aiofiles.open(arxml_temp, "wb") as af:
                await af.write(a_bytes)
            arxml_data = ArxmlAnalyzer.analyze_arxml(arxml_temp)
            
        # 3. Save CI/CD Pipeline if present
        if cicd_file and cicd_file.filename != "":
            cicd_temp = os.path.join("uploads", f"full_cicd_{int(time.time())}_{cicd_file.filename}")
            c_bytes = await cicd_file.read()
            async with aiofiles.open(cicd_temp, "wb") as cf:
                await cf.write(c_bytes)

        # 4. Perform Integrated Analysis
        # Note: PcapAnalyzer.analyze_pcap returns a dict that includes an 'expert' instance internally
        # but the static method might need a tweak to support the cicd_temp path.
        # For now, we perform the PCAP analysis and then manually inject CICD findings if needed.
        
        result = await asyncio.to_thread(PcapAnalyzer.analyze_pcap, pcap_temp, max_packets=4000, arxml_data=arxml_data)
        
        # BUG-003 FIX: 'expert' is never a key in analyze_pcap's return dict.
        # The 'expert' in result guard was always False, making CI/CD auditing dead code.
        if cicd_temp:
             from backend.tools.cicd_analyzer.cicd_audit_manager import CicdAuditManager
             cicd_manager = CicdAuditManager()
             cicd_findings = cicd_manager.audit_pipeline_file(cicd_temp)
             
             # Append to the result findings list directly.
             result.setdefault("findings", []).extend(cicd_findings)
             
        return result
        
    except Exception as e:
        return {"error": str(e)}
    finally:
        for path in [pcap_temp, arxml_temp, cicd_temp]:
            if path and os.path.exists(path):
                os.remove(path)
