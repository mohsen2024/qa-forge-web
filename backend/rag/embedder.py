"""
Local embedding client using Ollama's /api/embeddings endpoint.
Falls back gracefully when Ollama is unreachable.
"""
import logging
from typing import List, Optional

import httpx

logger = logging.getLogger(__name__)

_DEFAULT_MODEL = "nomic-embed-text"
_DEFAULT_BASE_URL = "http://localhost:11434"


class OllamaEmbedder:
    """
    Wraps Ollama's embedding API.  Uses nomic-embed-text by default
    (768-dim, excellent for technical/code content, runs fully local).
    """

    def __init__(
        self,
        model: str = _DEFAULT_MODEL,
        base_url: str = _DEFAULT_BASE_URL,
        timeout: float = 60.0,
    ):
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    # ── Single embedding ───────────────────────────────────────────────────

    def embed(self, text: str) -> Optional[List[float]]:
        """Return an embedding vector, or None on failure."""
        if not text.strip():
            return None
        try:
            resp = httpx.post(
                f"{self.base_url}/api/embeddings",
                json={"model": self.model, "prompt": text},
                timeout=self.timeout,
            )
            resp.raise_for_status()
            return resp.json().get("embedding")
        except httpx.ConnectError:
            logger.warning("Ollama not reachable at %s — RAG retrieval skipped.", self.base_url)
            return None
        except Exception as exc:
            logger.error("Embedding error: %s", exc)
            return None

    # ── Batch embeddings ───────────────────────────────────────────────────

    def embed_batch(self, texts: List[str]) -> List[Optional[List[float]]]:
        """Embed multiple texts. Returns a list aligned to inputs (None on per-item failure)."""
        return [self.embed(t) for t in texts]

    # ── Reachability check ─────────────────────────────────────────────────

    def is_available(self) -> bool:
        try:
            resp = httpx.get(f"{self.base_url}/api/tags", timeout=5)
            return resp.status_code == 200
        except Exception:
            return False

    def model_is_pulled(self) -> bool:
        """Check that the embedding model is actually present in Ollama."""
        try:
            resp = httpx.get(f"{self.base_url}/api/tags", timeout=5)
            if resp.status_code != 200:
                return False
            models = [m["name"] for m in resp.json().get("models", [])]
            return self.model in models or f"{self.model}:latest" in models
        except Exception:
            return False


def get_embedder() -> OllamaEmbedder:
    """
    Factory that reads from QAForge settings so the embedding model
    and base URL stay consistent with the rest of the LLM config.
    """
    try:
        from backend.core.config import settings
        return OllamaEmbedder(
            model=_DEFAULT_MODEL,
            base_url=settings.llm_base_url,
        )
    except Exception:
        return OllamaEmbedder()
