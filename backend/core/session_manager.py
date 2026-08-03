import threading
import time
from typing import Dict


class QASession:
    """
    Shared session context for the Web Dashboard.
    Ensures ARXML and findings persist across different browser tabs.
    """
    def __init__(self, session_id: str):
        self.session_id = session_id
        self.arxml_catalogue = None
        self.pcap_findings = []
        self.log_incidents = []
        self.arxml_path: str = ""
        self.last_updated = time.time()

    def update_timestamp(self):
        self.last_updated = time.time()


class SessionManager:
    """
    Global thread-safe session cache for the FastAPI backend.

    FIX-ISSUE-1: Added a class-level RLock so concurrent requests from
    multiple Uvicorn workers cannot corrupt the _sessions dict.
    """
    _sessions: Dict[str, QASession] = {}
    _lock = threading.RLock()

    @classmethod
    def get_session(cls, session_id: str = "default") -> QASession:
        with cls._lock:
            if session_id not in cls._sessions:
                cls._sessions[session_id] = QASession(session_id)
            return cls._sessions[session_id]

    @classmethod
    def clear_session(cls, session_id: str = "default") -> None:
        with cls._lock:
            cls._sessions.pop(session_id, None)

    @classmethod
    def list_sessions(cls) -> Dict[str, float]:
        """Return a mapping of session_id → last_updated timestamp (for diagnostics)."""
        with cls._lock:
            return {sid: s.last_updated for sid, s in cls._sessions.items()}
