import logging

from fastapi import APIRouter
from pydantic import BaseModel
from typing import Optional, List
import httpx

logger = logging.getLogger(__name__)

from backend.core.config import settings as app_settings
from backend.tools.ai.ollama_manager import OllamaExpertManager

router = APIRouter(prefix="/settings", tags=["Settings"])


class LLMConfig(BaseModel):
    provider: str
    model: str
    base_url: Optional[str] = None
    openai_api_key: Optional[str] = None
    anthropic_api_key: Optional[str] = None


class LLMStatus(BaseModel):
    provider: str
    model: str
    connected: bool
    available_models: List[str] = []
    has_expert: bool = False
    error: Optional[str] = None


@router.get("/llm", response_model=LLMConfig)
async def get_llm_config():
    return LLMConfig(
        provider=app_settings.llm_provider,
        model=app_settings.llm_model,
        base_url=app_settings.llm_base_url,
        openai_api_key="***" if app_settings.openai_api_key else "",
        anthropic_api_key="***" if app_settings.anthropic_api_key else "",
    )


@router.post("/llm")
async def update_llm_config(config: LLMConfig):
    logger.info("Updating LLM config: provider='%s' model='%s'", config.provider, config.model)
    app_settings.llm_provider = config.provider
    app_settings.llm_model = config.model
    if config.base_url:
        safe_url = config.base_url.strip()
        # BUG-021 FIX: Original regex checked for 'localhost:\d+' then tried to substitute
        # 'localhost\d+' (no colon) — these never overlapped and the normalization did nothing.
        # Simple prefix check handles all cases: bare hostname, http://, https://.
        if safe_url and not safe_url.startswith(("http://", "https://")):
            safe_url = "http://" + safe_url
        app_settings.llm_base_url = safe_url
    if config.openai_api_key and config.openai_api_key != "***":
        app_settings.openai_api_key = config.openai_api_key
    if config.anthropic_api_key and config.anthropic_api_key != "***":
        app_settings.anthropic_api_key = config.anthropic_api_key
        
    from backend.db import engine, SystemSettings
    from sqlmodel import Session
    with Session(engine) as session:
        db_settings = session.get(SystemSettings, 1)
        if not db_settings:
            db_settings = SystemSettings(id=1)
        db_settings.llm_provider = app_settings.llm_provider
        db_settings.llm_model = app_settings.llm_model
        db_settings.llm_base_url = app_settings.llm_base_url
        db_settings.openai_api_key = app_settings.openai_api_key
        db_settings.anthropic_api_key = app_settings.anthropic_api_key
        session.add(db_settings)
        session.commit()
        
    return {"status": "updated"}


@router.get("/llm/status", response_model=LLMStatus)
async def get_llm_status():
    logger.debug("Performing LLM connectivity check...")
    provider = app_settings.llm_provider
    model = app_settings.llm_model
    available_models = []
    connected = False
    has_expert = False
    error = None

    try:
        if provider == "ollama":
            async with httpx.AsyncClient(timeout=5) as client:
                resp = await client.get(f"{app_settings.llm_base_url}/api/tags")
                if resp.status_code == 200:
                    connected = True
                    data = resp.json()
                    available_models = [m["name"] for m in data.get("models", [])]
                    has_expert = await OllamaExpertManager.check_expert_exists(app_settings.llm_base_url)
        elif provider == "openai":
            connected = bool(app_settings.openai_api_key)
            if not connected:
                error = "No OpenAI API key configured"
        elif provider == "anthropic":
            connected = bool(app_settings.anthropic_api_key)
            if not connected:
                error = "No Anthropic API key configured"
    except Exception as e:
        error = str(e)

    logger.debug("LLM status check finished. connected=%s error=%s", connected, error)
    return LLMStatus(
        provider=provider,
        model=model,
        connected=connected,
        available_models=available_models,
        has_expert=has_expert,
        error=error,
    )


@router.get("/llm/models")
async def list_ollama_models():
    try:
        async with httpx.AsyncClient(timeout=5) as client:
            resp = await client.get(f"{app_settings.llm_base_url}/api/tags")
            if resp.status_code == 200:
                data = resp.json()
                return {"models": [m["name"] for m in data.get("models", [])]}
    except Exception:
        pass
    # BUG-004 FIX: Always return a valid dict; null response crashes the frontend.
    return {"models": []}


@router.post("/llm/train")
async def train_expert_model():
    if app_settings.llm_provider != "ollama":
        return {"status": "error", "message": "Expert training is only supported for local Ollama provider."}
    return await OllamaExpertManager.create_expert_model(app_settings.llm_base_url, app_settings.llm_model)

