"""
Typed data models for the Log Anomaly Detector.

Using TypedDict (not dataclass) so results can be JSON-serialised by
FastAPI/Pydantic without any extra adapter layer.
"""
from __future__ import annotations
from typing import List, Optional
try:
    from typing import TypedDict
except ImportError:
    from typing_extensions import TypedDict  # Python < 3.8 fallback


class RawAnomaly(TypedDict):
    """One matched anomaly line (or multi-line block)."""
    ecu: str
    timestamp: Optional[str]
    score: int                     # Raw additive score (pre-normalisation)
    text: str
    line_num: int
    reasons: List[str]             # Human-readable rule descriptions that fired
    source: str                    # Originating filename


class TimeWindow(TypedDict):
    start: Optional[str]
    end: Optional[str]


class Incident(TypedDict):
    """A cluster of temporally / proximity-correlated anomalies."""
    id: str
    risk_score: float              # Normalised 0-100 ASIL-aligned score
    risk_label: str                # LOW | MEDIUM | HIGH | CRITICAL
    asil_hint: str                 # Suggested ASIL level: A | B | C | D | QM
    involved_ecus: List[str]
    anomaly_count: int
    time_window: TimeWindow
    description: str               # Taken from the highest-scored event
    pcap_link_hint: str
    findings: List[RawAnomaly]


class AnalysisSummary(TypedDict):
    total_files_analyzed: int
    total_lines: int
    total_anomalies_found: int
    correlated_incidents: int
    raw_anomalies_truncated: bool
    rules_version: str
    log_format_hints: List[str]    # Formats detected (iso8601, syslog, dlt, …)


class AnalysisResult(TypedDict):
    summary: AnalysisSummary
    incidents: List[Incident]
    raw_anomalies: List[RawAnomaly]
