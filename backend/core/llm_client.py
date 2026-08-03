from abc import ABC, abstractmethod
from typing import Optional
import httpx
import time
import logging

logger = logging.getLogger(__name__)


class BaseLLMClient(ABC):
    @abstractmethod
    def complete(self, prompt: str, system: str = "", json_mode: bool = False, 
                 model_override: str = None, timeout: int = None) -> str:
        ...


class OllamaClient(BaseLLMClient):
    def __init__(self, model: str, base_url: str, timeout: int = 300):
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def complete(self, prompt: str, system: str = "", json_mode: bool = False, model_override: str = None, timeout: int = None) -> str:
        actual_model = model_override or self.model
        logger.debug("Requesting completion from model='%s' prompt_len=%d", actual_model, len(prompt))
        payload = {
            "model": actual_model,
            "prompt": prompt,
            "system": system,
            "stream": False,
            "options": {
                "num_ctx": 8192,
                "num_predict": 4096
            }
        }
        if json_mode:
            payload["format"] = "json"
            
        from backend.core.config import settings as _cfg
        max_retries = _cfg.llm_max_retries
        delay = _cfg.llm_retry_delay
        last_exc: Exception = None
        for attempt in range(max_retries + 1):
            try:
                start = time.time()
                resp = httpx.post(
                    f"{self.base_url}/api/generate",
                    json=payload,
                    timeout=timeout or self.timeout,
                )
                resp.raise_for_status()
                duration = time.time() - start
                logger.debug("Ollama completed in %.2fs (attempt %d)", duration, attempt + 1)
                return resp.json()["response"]
            except (httpx.TimeoutException, httpx.ConnectError) as exc:
                last_exc = exc
                if attempt < max_retries:
                    logger.warning(
                        "Ollama call failed (attempt %d/%d): %s — retrying in %.1fs",
                        attempt + 1, max_retries + 1, exc, delay,
                    )
                    time.sleep(delay)
                    delay *= 2.0  # exponential back-off
        raise last_exc

    def complete_stream(self, prompt: str, system: str = "", model_override: str = None, timeout: int = None):
        """Generator that yields text chunks from the Ollama streaming API."""
        payload = {
            "model": model_override or self.model,
            "prompt": prompt,
            "system": system,
            "stream": True,
        }
        with httpx.stream("POST", f"{self.base_url}/api/generate",
                          json=payload, timeout=timeout or self.timeout) as resp:
            resp.raise_for_status()
            for line in resp.iter_lines():
                if line:
                    import json as _json
                    try:
                        chunk = _json.loads(line)
                        text = chunk.get("response", "")
                        if text:
                            yield text
                        if chunk.get("done"):
                            break
                    except Exception:
                        continue

    def test_connection(self) -> bool:
        try:
            resp = httpx.get(f"{self.base_url}/api/tags", timeout=5)
            return resp.status_code == 200
        except Exception:
            return False

    def list_models(self):
        try:
            resp = httpx.get(f"{self.base_url}/api/tags", timeout=5)
            data = resp.json()
            return [m["name"] for m in data.get("models", [])]
        except Exception:
            return []



class OpenAIClient(BaseLLMClient):
    def __init__(self, api_key: str, model: str = "gpt-4o-mini"):
        try:
            import openai
            self.client = openai.OpenAI(api_key=api_key)
            self.model = model
        except ImportError:
            raise ImportError("openai package not installed. Run: pip install openai")

    def complete(self, prompt: str, system: str = "", json_mode: bool = False,
                  model_override: str = None, timeout: int = None) -> str:
        actual_model = model_override or self.model
        logger.debug("Requesting completion from model='%s' prompt_len=%d", actual_model, len(prompt))
        messages = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})
        
        # BUG-010 FIX: Accept model_override and timeout to match OllamaClient's signature.
        # pcap.py router passes these and previously caused TypeError on all cloud providers.
        chosen_model = model_override or self.model
        kwargs = {"model": chosen_model, "messages": messages}
        if json_mode:
            kwargs["response_format"] = {"type": "json_object"}
            
        resp = self.client.chat.completions.create(**kwargs)
        return resp.choices[0].message.content

    def test_connection(self) -> bool:
        try:
            self.client.models.list()
            return True
        except Exception:
            return False


class AnthropicClient(BaseLLMClient):
    def __init__(self, api_key: str, model: str = "claude-haiku-20240307"):
        try:
            import anthropic
            self.client = anthropic.Anthropic(api_key=api_key)
            self.model = model
        except ImportError:
            raise ImportError("anthropic package not installed. Run: pip install anthropic")

    def complete(self, prompt: str, system: str = "", json_mode: bool = False,
                  model_override: str = None, timeout: int = None) -> str:
        actual_model = model_override or self.model
        logger.debug("Requesting completion from model='%s' prompt_len=%d", actual_model, len(prompt))
        # BUG-010 FIX: Accept and ignore model_override/timeout for interface compatibility.
        # Note: Anthropic doesn't have a strict "JSON mode" at the API Level like others, 
        # but we include the flag for interface compatibility. 
        # We handle extraction in the router.
        chosen_model = model_override or self.model
        msg = self.client.messages.create(
            model=chosen_model,
            max_tokens=4096,
            system=system or "You are a senior QA engineer. Respond ONLY with valid JSON.",
            messages=[{"role": "user", "content": prompt}],
        )
        return msg.content[0].text

    def test_connection(self) -> bool:
        try:
            self.client.messages.create(
                model=self.model,
                max_tokens=10,
                messages=[{"role": "user", "content": "ping"}],
            )
            return True
        except Exception:
            return False


def get_llm_client(settings) -> BaseLLMClient:
    if settings.llm_provider == "ollama":
        return OllamaClient(settings.llm_model, settings.llm_base_url, timeout=settings.llm_timeout)
    elif settings.llm_provider == "openai":
        return OpenAIClient(settings.openai_api_key)
    elif settings.llm_provider == "anthropic":
        return AnthropicClient(settings.anthropic_api_key)
    raise ValueError(f"Unknown LLM provider: {settings.llm_provider}")
