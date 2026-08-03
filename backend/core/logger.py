import logging
import sys
import os
from typing import Any, Dict
import json

class StructuredLogger:
    """
    Automotive-grade structured logger for QA Forge.
    Outputs logs in JSON format for easy ingestion by ELK/Splunk.
    """
    def __init__(self, name: str):
        self.logger = logging.getLogger(name)
        if not self.logger.handlers:
            handler = logging.StreamHandler(sys.stdout)
            formatter = logging.Formatter('%(message)s')
            handler.setFormatter(formatter)
            self.logger.addHandler(handler)
            self.logger.setLevel(logging.DEBUG)

    def _log(self, level: str, msg: str, extra: Dict[str, Any] = None):
        log_data = {
            "timestamp": logging.Formatter('%(asctime)s').format(logging.LogRecord("", 0, "", 0, "", (), None)),
            "level": level,
            "module": self.logger.name,
            "message": msg,
            "expert_context": extra or {}
        }
        # In development, we use human readable; in production we use JSON
        if os.environ.get("ENV") == "PROD":
            getattr(self.logger, level.lower())(json.dumps(log_data))
        else:
            # Development: [LEVEL] Module: Message {extra}
            extra_str = f" | {extra}" if extra else ""
            getattr(self.logger, level.lower())(f"[{level}] {self.logger.name}: {msg}{extra_str}")

    def info(self, msg: str, **kwargs): self._log("INFO", msg, kwargs)
    def error(self, msg: str, **kwargs): self._log("ERROR", msg, kwargs)
    def debug(self, msg: str, **kwargs): self._log("DEBUG", msg, kwargs)
    def warning(self, msg: str, **kwargs): self._log("WARNING", msg, kwargs)

def get_logger(name: str) -> StructuredLogger:
    return StructuredLogger(name)
