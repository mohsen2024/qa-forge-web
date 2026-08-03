import os, json, time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from fastapi import APIRouter, UploadFile, File, Form, BackgroundTasks
from fastapi.responses import FileResponse
from typing import Optional
import httpx

from backend.core.config import settings as app_settings
from backend.db import create_job, update_job, get_jobs
from backend.core.ai_utils import SafeParser

router = APIRouter(prefix="/test-gen", tags=["AI Test Case Generator"])

# Prompts moved to backend.core.prompts.PromptLibrary

# Hard ceiling for one generation job (matches OllamaClient default + small buffer).
# This prevents the DB job from staying "running" forever if the LLM thread hangs,
# which would cause any future frontend poll loop to spin indefinitely again.
_GENERATION_TIMEOUT_S: float = app_settings.llm_timeout + 30.0


def _run_generation(job_id: int, content: str, input_type: str, framework: str, max_cases: int, asil_level: str = ""):
    print(f"DEBUG(TestGen): Starting generation for Job {job_id} (len={len(content)}, timeout={_GENERATION_TIMEOUT_S}s)")
    start = time.time()
    raw = ""
    try:
        from backend.core.llm_client import get_llm_client
        from backend.core.prompts import PromptLibrary
        llm = get_llm_client(app_settings)

        # ── RAG Augmentation ──────────────────────────────────────────────
        # Retrieve relevant automotive standards & past test patterns.
        # Silently skipped if knowledge base has not been built yet.
        retrieved_chunks = []
        try:
            from backend.rag.testgen_rag import TestGenRAG
            rag = TestGenRAG()
            if rag.is_indexed():
                retrieved_chunks = rag.retrieve(
                    input_text=content,
                    framework=framework,
                    asil_level=asil_level,
                    top_k=5,
                )
                print(f"DEBUG(TestGen): RAG retrieved {len(retrieved_chunks)} chunks for Job {job_id}")
        except Exception as _rag_exc:
            print(f"DEBUG(TestGen): RAG skipped — {_rag_exc}")

        prompt = PromptLibrary.build_test_gen_prompt(
            content, input_type, framework, max_cases, asil_level,
            retrieved_chunks=retrieved_chunks,
        )
        system = PromptLibrary.AUTOMOTIVE_TEST_GEN_SYSTEM

        # FIX: wrap the blocking LLM call in a ThreadPoolExecutor so we can enforce
        # a hard wall-clock timeout. Without this, a hung Ollama/OpenAI call leaves
        # the job in "running" state indefinitely — causing the frontend poll loop to
        # spin forever even after a page refresh.
        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(llm.complete, prompt, system, True)
            try:
                raw = future.result(timeout=_GENERATION_TIMEOUT_S)
            except FuturesTimeoutError:
                future.cancel()
                elapsed = round(time.time() - start, 1)
                raise TimeoutError(
                    f"LLM did not respond within {_GENERATION_TIMEOUT_S}s ({elapsed}s elapsed). "
                    "Try reducing Max Cases or switching to a faster model."
                )

        data, parse_err = SafeParser.extract_json(raw)

        if data:
            print(f"DEBUG(TestGen): Job {job_id} succeeded. Generated {len(data.get('test_cases', []))} cases.")
            update_job(job_id, "done", result_json=json.dumps(data), raw_response=raw, duration=time.time() - start)
        else:
            print(f"DEBUG(TestGen): Job {job_id} failed parsing JSON: {parse_err}")
            update_job(job_id, "error", error_message=parse_err, raw_response=raw, duration=time.time() - start)

    except Exception as e:
        print(f"DEBUG: Gen error type: {type(e).__name__}, content: {str(e)}")
        update_job(job_id, "error", error_message=str(e), raw_response=raw, duration=time.time() - start)


@router.post("/generate")
async def generate_test_cases(
    background_tasks: BackgroundTasks,
    file: Optional[UploadFile] = File(None),
    content: Optional[str] = Form(None),
    input_type: str = Form("openapi"),
    framework: str = Form("pytest"),
    max_cases: int = Form(8),
    asil_level: str = Form(""),
):
    full_text = ""
    fname = None
    
    if file:
        raw_bytes = await file.read()
        full_text += f"\n--- ATTACHED FILE ({file.filename}) ---\n"
        full_text += raw_bytes.decode("utf-8", errors="replace")
        fname = file.filename
    
    if content:
        full_text += f"\n--- USER INSTRUCTIONS ---\n{content}\n"
    
    if not full_text:
        return {"error": "Provide either a file or natural language instructions."}

    job = create_job("test_gen", input_file=fname)
    print(f"DEBUG(TestGen): Created Job {job.id} for input='{fname or 'text'}'")
    background_tasks.add_task(_run_generation, job.id, full_text, input_type, framework, max_cases, asil_level)
    return {"job_id": job.id, "status": "running"}


@router.get("/job/{job_id}")
async def get_job_status(job_id: int):
    from backend.db import get_job
    job = get_job(job_id)
    if not job:
        return {"error": "Job not found"}
    result = None
    if job.result_json:
        try:
            result = json.loads(job.result_json)
        except Exception:
            result = None
    return {
        "id": job.id,
        "status": job.status,
        "result": result,
        "raw_response": job.raw_response,
        "error": job.error_message,
        "duration": job.duration_seconds,
    }
