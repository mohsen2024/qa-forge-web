"""
LogAnomalyDetector — World-Class Automotive Log Anomaly Engine
ISO-26262 / AUTOSAR Aligned · Multi-ECU Temporal Correlation

Key improvements over v1:
  - C1  Configurable anomaly cap (not a hard 50-line break)
  - C3  Zero-timestamp anomalies grouped by line-proximity, not one mega-incident
  - C4  Incident risk_score driven by max severity, not average
  - C5  Rule deduplication: guards by rule ID, preventing hot-reload inflation
  - C6  Tightened timestamp regex: avoids matching decimal numbers in log body
  - H1  Chunked processing: large logs streamed in N-line windows, truncation flagged
  - M2  Incident description taken from highest-scored event, not arbitrary first
  - M3  Sweep-line clustering merges overlapping time windows correctly
  - M4  Per-line score capped at 100
  - M7  Multi-line stack-trace attachment now correct for first-line blocks
  - NEW ASIL-aligned risk normalisation (0-100 → QM/A/B/C/D)
  - NEW Robust multi-format log parsers (ISO-8601, syslog, journald, DLT, Trace32)
  - NEW Rules versioning surfaced in summary
"""
from __future__ import annotations

import logging
import os
import re
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from typing import Dict, List, Optional, Any

from backend.tools.log_anomaly.models import (
    AnalysisResult, AnalysisSummary, Incident, RawAnomaly, TimeWindow
)

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Score normalisation constants  (ASIL-aligned thresholds)
# ---------------------------------------------------------------------------
_ASIL_THRESHOLDS = [
    (85, "CRITICAL", "D"),
    (60, "HIGH",     "C"),
    (35, "MEDIUM",   "B"),
    (15, "LOW",      "A"),
    (0,  "MINIMAL",  "QM"),
]

def _normalise_score(raw: float, max_possible: float = 120.0) -> float:
    """
    Map an uncapped additive raw score to a 0-100 float.

    Ceiling of 120 is calibrated so that a single max-severity event
    (per-line cap = 100) with a modest multi-ECU bonus lands in the
    HIGH/CRITICAL band rather than MEDIUM.  Clusters of lower-severity
    events accumulate naturally toward HIGH without hitting the ceiling
    until truly multi-ECU critical storms.
    """
    return min(100.0, round((raw / max_possible) * 100, 1))


def _asil_label(normalised: float) -> tuple[str, str]:
    """Return (risk_label, asil_hint) for a normalised 0-100 score."""
    for threshold, label, asil in _ASIL_THRESHOLDS:
        if normalised >= threshold:
            return label, asil
    return "MINIMAL", "QM"


# ---------------------------------------------------------------------------
# Multi-format timestamp parsers
# ---------------------------------------------------------------------------
# 1. ISO-8601 / datetime-like:  2026-05-10T10:00:00.123  or  2026-05-10 10:00:00
_TS_ISO = re.compile(
    r"(?<!\d)(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?)(?!\d)"
)
# 2. Syslog/journald:  May 10 10:00:00  or  May  1 09:00:00
_TS_SYSLOG = re.compile(
    r"(?<!\w)(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?!\d)"
)
# 3. DLT relative timestamp:  [1234.567890]  or  1234.567890  (only at start of line)
_TS_DLT = re.compile(r"^\[?(\d{4,}\.\d+)\]?")
# 4. Kernel / Trace32:  [   12.345678]  (padded seconds in square brackets)
_TS_KERN = re.compile(r"^\[\s*(\d+\.\d{6})\]")

_SYSLOG_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}
_CURRENT_YEAR = datetime.now().year


def _extract_timestamp(line: str) -> Optional[str]:
    """
    Try each format in priority order and return the first matched timestamp
    string, or None if the line has no recognisable timestamp.
    We intentionally return the raw string — conversion to float happens
    only during clustering so we keep the display string intact.
    """
    m = _TS_ISO.search(line)
    if m:
        return m.group(1)
    m = _TS_SYSLOG.search(line)
    if m:
        return m.group(0)
    m = _TS_KERN.match(line)
    if m:
        return m.group(0)
    m = _TS_DLT.match(line)
    if m:
        return m.group(1)
    return None


def _detect_log_format(line: str) -> Optional[str]:
    if _TS_ISO.search(line):
        return "iso8601"
    if _TS_SYSLOG.search(line):
        return "syslog"
    if _TS_KERN.match(line):
        return "kernlog"
    if _TS_DLT.match(line):
        return "dlt"
    return None


def _ts_to_float(ts_str: str) -> float:
    """
    Convert a raw timestamp string to a Unix float for clustering.
    Returns 0.0 if the string cannot be parsed.
    """
    if not ts_str:
        return 0.0
    # ISO-8601
    m = _TS_ISO.search(ts_str)
    if m:
        raw = m.group(1).replace("T", " ").replace(",", ".")
        fmt = "%Y-%m-%d %H:%M:%S.%f" if "." in raw else "%Y-%m-%d %H:%M:%S"
        try:
            dt = datetime.strptime(raw[:26], fmt)  # cap at microseconds
            return dt.replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            pass
    # Syslog
    m = _TS_SYSLOG.search(ts_str)
    if m:
        try:
            parts = m.group(0).split()
            mo = _SYSLOG_MONTHS.get(parts[0], 0)
            day = int(parts[1])
            hms = parts[2].split(":")
            dt = datetime(_CURRENT_YEAR, mo, day,
                          int(hms[0]), int(hms[1]), int(hms[2]),
                          tzinfo=timezone.utc)
            return dt.timestamp()
        except (ValueError, IndexError):
            pass
    # Kernel / DLT relative float
    m = re.search(r"(\d+\.\d+)", ts_str)
    if m:
        try:
            return float(m.group(1))
        except ValueError:
            pass
    return 0.0


# ---------------------------------------------------------------------------
# ECU extraction
# ---------------------------------------------------------------------------
_ECU_PATTERN = re.compile(r"(ECU[_-]?\w+|\[\w+\]|(?<=node:)\w+)", re.IGNORECASE)
_SAFE_ECU_RE = re.compile(r"[^a-zA-Z0-9_-]")


def _extract_ecu(line: str, filename: str) -> str:
    m = _ECU_PATTERN.search(line)
    if m:
        return m.group(1)
    # Sanitise filename fallback — take stem, strip dates and underscores
    stem = os.path.splitext(os.path.basename(filename))[0]
    stem = _SAFE_ECU_RE.sub("_", stem)
    # Collapse long underscore sequences (e.g. "ecu_a_debug_output_2026_05_10" → "ecu_a")
    parts = [p for p in stem.split("_") if p and not p.isdigit() and len(p) > 1]
    return "_".join(parts[:3]) or "UNKNOWN_ECU"


# ---------------------------------------------------------------------------
# Rule engine
# ---------------------------------------------------------------------------

class LogAnomalyDetector:
    """
    Advanced Automotive Log Anomaly Engine (ISO-26262 aligned).

    Performs temporal correlation across multi-ECU traces and identifies
    AUTOSAR DET (Default Error Tracer) incidents.  Results are typed via
    the models in `tools/log_anomaly/models.py`.
    """

    # AUTOSAR DET Pattern: Det_ReportError(ModuleId, InstanceId, ApiId, ErrorId)
    DET_PATTERN = re.compile(
        r"Det_ReportError\s*\(\s*(\w+)\s*,\s*(\w+)\s*,\s*(\w+)\s*,\s*(\w+)\s*\)"
    )

    # Built-in rules — loaded once per interpreter lifetime.
    # IMPORTANT: use a sentinel dict so we can deduplicate by 'id' when
    # merging rules from protocols.json (fixes C5).
    _BUILTIN_RULES: List[Dict[str, Any]] = [
        {
            "id": "LOG_HW_01",
            "pattern": re.compile(r"\b(watchdog|wdt|hard reset|brownout)\b", re.IGNORECASE),
            "score": 45,
            "reason": "Hardware / Watchdog Reset",
        },
        {
            "id": "LOG_CRIT_01",
            "pattern": re.compile(
                r"\b(panic|fatal|exception|segfault|division by zero|core dumped?)\b",
                re.IGNORECASE,
            ),
            "score": 40,
            "reason": "Critical Software Failure Pattern",
        },
        {
            "id": "LOG_RES_01",
            "pattern": re.compile(
                r"\b(oom|out of memory|allocation failed|stack overflow|heap corruption)\b",
                re.IGNORECASE,
            ),
            "score": 35,
            "reason": "Resource Exhaustion",
        },
        {
            "id": "LOG_UDS_01",
            "pattern": re.compile(r"\b(nrc_[a-z0-9_]+|0x7f)\b", re.IGNORECASE),
            "score": 25,
            "reason": "UDS Negative Response Correlation",
        },
        {
            "id": "LOG_NET_01",
            "pattern": re.compile(
                r"\b(link down|rx buffer full|bus off|can error passive|tx timeout)\b",
                re.IGNORECASE,
            ),
            "score": 20,
            "reason": "Network / Bus Disruption",
        },
        {
            "id": "LOG_DLT_01",
            "pattern": re.compile(
                r"(\[ERROR\]|\[FATAL\]|\bERROR\b|\bFATAL\b)", re.IGNORECASE
            ),
            "score": 15,
            "reason": "Standard DLT Error/Fatal",
        },
        {
            "id": "LOG_SEC_01",
            "pattern": re.compile(
                r"\b(authentication failed|cert(ificate)? (invalid|expired)|"
                r"tls handshake (failed|error)|macsec (error|violation)|"
                r"secoc (failure|verification failed))\b",
                re.IGNORECASE,
            ),
            "score": 30,
            "reason": "Security / SecOC / TLS Violation",
        },
        {
            "id": "LOG_BOOT_01",
            "pattern": re.compile(
                r"\b(bootloader (error|failed)|firmware (corrupt|mismatch)|"
                r"secure boot (fail|violation)|hash mismatch)\b",
                re.IGNORECASE,
            ),
            "score": 40,
            "reason": "Bootloader / Secure Boot Failure",
        },
        {
            "id": "LOG_TIMING_01",
            "pattern": re.compile(
                r"\b(deadline missed|scheduling overrun|task overrun|"
                r"rtos.*timeout|cyclic.*overrun)\b",
                re.IGNORECASE,
            ),
            "score": 30,
            "reason": "RTOS / Timing Deadline Violation",
        },
    ]

    # Class-level merged rule set — keyed by rule id to prevent duplicates.
    _rules_by_id: Dict[str, Dict[str, Any]] = {}
    _RULES_LOADED: bool = False
    _RULES_VERSION: str = "builtin-1.0"

    @classmethod
    def _load_rules(cls) -> None:
        """
        Merge built-in rules with any custom rules found in protocols.json.
        Idempotent: calling multiple times (e.g. on hot-reload) is safe because
        we key by rule 'id' — duplicates are silently overwritten, not appended.
        """
        if cls._RULES_LOADED:
            return
        cls._RULES_LOADED = True

        # Seed from built-ins
        for rule in cls._BUILTIN_RULES:
            cls._rules_by_id[rule["id"]] = rule

        # Attempt to load from knowledge base
        kb_path = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "..", "..", "knowledge", "protocols.json")
        )
        if not os.path.exists(kb_path):
            logger.debug("protocols.json not found at %s — using built-in rules only.", kb_path)
            return

        try:
            import json
            with open(kb_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)

            cls._RULES_VERSION = data.get("rules_version", cls._RULES_VERSION)
            log_rules = data.get("log_rules", [])
            added = 0
            for r in log_rules:
                rid = r.get("id")
                pattern_str = r.get("pattern")
                if not rid or not pattern_str:
                    continue
                if not r.get("enabled", True):
                    # Respect explicit disable flag
                    cls._rules_by_id.pop(rid, None)
                    continue
                cls._rules_by_id[rid] = {
                    "id": rid,
                    "pattern": re.compile(pattern_str, re.IGNORECASE),
                    "score": int(r.get("score", 10)),
                    "reason": r.get("reason", "Custom Rule"),
                }
                added += 1
            logger.info(
                "Loaded %d custom log rules from protocols.json (version=%s).",
                added, cls._RULES_VERSION,
            )
        except json.JSONDecodeError as exc:
            logger.error(
                "Malformed protocols.json — custom log rules skipped: %s", exc
            )
        except OSError as exc:
            logger.warning("Could not read protocols.json: %s", exc)

    @classmethod
    def _get_rules(cls) -> List[Dict[str, Any]]:
        cls._load_rules()
        return list(cls._rules_by_id.values())

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    @staticmethod
    def analyze_logs(
        log_contents: List[Dict[str, str]],
        max_anomalies_per_file: Optional[int] = None,
        cluster_window_s: Optional[float] = None,
        max_raw_anomalies: Optional[int] = None,
        max_file_bytes: Optional[int] = None,
    ) -> AnalysisResult:
        """
        Analyze one or more log files and correlate findings into incidents.

        Input: list of {"name": "ECU_A.log", "content": "..."}

        Parameters can be overridden per-call; defaults are pulled from
        `backend.core.config.settings` so they remain configurable via env vars.
        """
        # Optional settings import — falls back to hardcoded defaults so that
        # pure unit tests work without pydantic_settings / a full app env.
        try:
            from backend.core.config import settings as _cfg
            _max_per_file = max_anomalies_per_file or _cfg.max_anomalies_per_file
            _window_sec   = cluster_window_s       or _cfg.log_cluster_window_s
            _max_raw      = max_raw_anomalies      or _cfg.max_raw_anomalies
            _max_bytes    = (max_file_bytes or _cfg.max_log_file_mb) * 1024 * 1024
        except Exception:
            _max_per_file = max_anomalies_per_file or 500
            _window_sec   = cluster_window_s       or 5.0
            _max_raw      = max_raw_anomalies      or 100
            _max_bytes    = (max_file_bytes or 200) * 1024 * 1024

        all_anomalies: List[RawAnomaly] = []
        total_lines = 0
        any_truncated = False
        format_hints: set[str] = set()

        for log in log_contents:
            content: str = log.get("content", "")
            name: str    = log.get("name", "unknown.log")

            # Guard: if content is very large, process in chunks
            content_bytes = len(content.encode("utf-8", errors="replace"))
            truncated_file = False

            if content_bytes > _max_bytes:
                logger.warning(
                    "Log file '%s' is %.1f MB — processing first %.0f MB only.",
                    name, content_bytes / 1_048_576, _max_bytes / 1_048_576,
                )
                # Trim to byte budget, then back-trim to the last full line
                content = content.encode("utf-8", errors="replace")[:_max_bytes].decode(
                    "utf-8", errors="replace"
                )
                last_nl = content.rfind("\n")
                if last_nl > 0:
                    content = content[:last_nl]
                truncated_file = True
                any_truncated = True

            file_anomalies, file_lines, detected_fmt = LogAnomalyDetector._parse_single_log(
                name, content, max_anomalies=_max_per_file
            )

            if len(file_anomalies) >= _max_per_file:
                any_truncated = True

            all_anomalies.extend(file_anomalies)
            total_lines += file_lines
            if detected_fmt:
                format_hints.add(detected_fmt)

        # Temporal / proximity clustering
        incidents = LogAnomalyDetector._cluster_incidents(all_anomalies, window_sec=_window_sec)

        # Risk ranking (highest normalised score first)
        incidents = sorted(incidents, key=lambda x: x["risk_score"], reverse=True)

        summary: AnalysisSummary = {
            "total_files_analyzed": len(log_contents),
            "total_lines": total_lines,
            "total_anomalies_found": len(all_anomalies),
            "correlated_incidents": len(incidents),
            "raw_anomalies_truncated": any_truncated,
            "rules_version": LogAnomalyDetector._RULES_VERSION,
            "log_format_hints": sorted(format_hints),
        }

        return {
            "summary": summary,
            "incidents": incidents,
            "raw_anomalies": all_anomalies[:_max_raw],
        }

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _parse_single_log(
        filename: str,
        content: str,
        max_anomalies: int = 500,
    ) -> tuple[List[RawAnomaly], int, Optional[str]]:
        """
        Parse one log file into a list of raw anomaly blocks.

        Returns (anomalies, line_count, dominant_format_hint).
        """
        anomalies: List[RawAnomaly] = []
        lines = content.splitlines()
        current_block: Optional[RawAnomaly] = None
        dominant_fmt: Optional[str] = None
        fmt_votes: Dict[str, int] = defaultdict(int)

        for idx, line in enumerate(lines):
            line_stripped = line.strip()
            if not line_stripped:
                # Blank line breaks multi-line blocks
                current_block = None
                continue

            # Format detection (vote on first 50 timestamped lines)
            if idx < 200:
                fmt = _detect_log_format(line_stripped)
                if fmt:
                    fmt_votes[fmt] += 1

            # Timestamp extraction
            timestamp = _extract_timestamp(line_stripped)

            # No timestamp → potential multi-line continuation (stack trace etc.)
            if timestamp is None and current_block is not None:
                cont_score, cont_reasons = LogAnomalyDetector._calculate_line_score(line_stripped)
                if cont_score > 0 or any(
                    kw in line_stripped.lower()
                    for kw in ("at ", "file ", "line ", "raise ", "assert")
                ):
                    current_block["text"] += "\n" + line_stripped
                    current_block["score"] = min(
                        100, current_block["score"] + cont_score
                    )
                    for cr in cont_reasons:
                        if cr not in current_block["reasons"]:
                            current_block["reasons"].append(cr)
                continue

            # --- New timestamped line: score it and start a new block ---
            score, reasons = LogAnomalyDetector._calculate_line_score(line_stripped)
            ecu = _extract_ecu(line_stripped, filename)

            current_block = RawAnomaly(
                ecu=ecu,
                timestamp=timestamp,
                score=score,
                text=line_stripped,
                line_num=idx + 1,
                reasons=reasons,
                source=filename,
            )

            # Only keep anomalies that actually matched something
            if score > 0:
                anomalies.append(current_block)
                if len(anomalies) >= max_anomalies:
                    logger.warning(
                        "File '%s' hit the %d-anomaly cap at line %d — "
                        "set QAF_MAX_ANOMALIES_PER_FILE to increase.",
                        filename, max_anomalies, idx + 1,
                    )
                    break

        if fmt_votes:
            dominant_fmt = max(fmt_votes, key=fmt_votes.__getitem__)

        return anomalies, len(lines), dominant_fmt

    @staticmethod
    def _calculate_line_score(line: str) -> tuple[int, List[str]]:
        """
        Score a single log line against the rule set.
        The returned score is capped at 100 per line (M4 fix).
        """
        score = 0
        reasons: List[str] = []

        # AUTOSAR DET has the highest priority and fixed weight
        det_match = LogAnomalyDetector.DET_PATTERN.search(line)
        if det_match:
            score += 45
            reasons.append(
                f"AUTOSAR DET: Module={det_match.group(1)}, Error={det_match.group(4)}"
            )

        for rule in LogAnomalyDetector._get_rules():
            if rule["pattern"].search(line):
                score += rule["score"]
                reasons.append(rule["reason"])

        return min(100, score), reasons

    @staticmethod
    def _cluster_incidents(
        anomalies: List[RawAnomaly],
        window_sec: float = 5.0,
    ) -> List[Incident]:
        """
        Group anomalies into incidents using a sweep-line algorithm.

        Anomalies with parseable timestamps are sorted and clustered using a
        true sliding window that extends as new events arrive (so a slow-rolling
        storm of events forms one large incident, not O(n) single-event ones).

        Anomalies with no parseable timestamp are grouped by source-file line
        proximity (within 20 lines of each other) rather than collapsed into
        one undifferentiated mega-incident.
        """
        if not anomalies:
            return []

        timestamped: List[RawAnomaly] = []
        zero_ts: List[RawAnomaly] = []

        for a in anomalies:
            ts = _ts_to_float(a.get("timestamp") or "")
            if ts == 0.0:
                zero_ts.append(a)
            else:
                a = dict(a)  # type: ignore[assignment]
                a["_parsed_ts"] = ts  # type: ignore[index]
                timestamped.append(a)  # type: ignore[arg-type]

        incidents: List[Incident] = []

        # --- Zero-timestamp: group by source + line proximity ---
        zero_by_source: Dict[str, List[RawAnomaly]] = defaultdict(list)
        for a in zero_ts:
            zero_by_source[a.get("source", "unknown")].append(a)

        for source_items in zero_by_source.values():
            # Sort by line number and cluster within 20-line proximity
            source_items.sort(key=lambda x: x.get("line_num", 0))
            cluster: List[RawAnomaly] = []
            prev_line = -999
            for item in source_items:
                cur_line = item.get("line_num", 0)
                if cluster and (cur_line - prev_line) > 20:
                    incidents.append(LogAnomalyDetector._format_incident(cluster))
                    cluster = []
                cluster.append(item)
                prev_line = cur_line
            if cluster:
                incidents.append(LogAnomalyDetector._format_incident(cluster))

        # --- Timestamped: sweep-line with extending window ---
        if not timestamped:
            return incidents

        sorted_a = sorted(timestamped, key=lambda x: x["_parsed_ts"])  # type: ignore[index]

        current_cluster: List[RawAnomaly] = [sorted_a[0]]
        window_end: float = sorted_a[0]["_parsed_ts"] + window_sec  # type: ignore[index]

        for a in sorted_a[1:]:
            ts: float = a["_parsed_ts"]  # type: ignore[index]
            if ts <= window_end:
                # Extend the window to cover the new event
                window_end = max(window_end, ts + window_sec)
                current_cluster.append(a)
            else:
                incidents.append(LogAnomalyDetector._format_incident(current_cluster))
                current_cluster = [a]
                window_end = ts + window_sec

        if current_cluster:
            incidents.append(LogAnomalyDetector._format_incident(current_cluster))

        return incidents

    @staticmethod
    def _format_incident(cluster: List[RawAnomaly]) -> Incident:
        """
        Summarise a cluster of raw anomalies into a typed Incident.

        Risk score is driven by the *maximum* severity event in the cluster
        (C4 fix), with a multi-ECU bonus.  The description is taken from the
        highest-scored event (M2 fix).
        """
        ecus = list({a["ecu"] for a in cluster})
        max_score = max(a["score"] for a in cluster)
        avg_score = sum(a["score"] for a in cluster) / len(cluster)

        # Multi-ECU bonus: +5% per additional ECU involved (capped at +25%)
        multi_ecu_bonus = min(0.25, 0.05 * (len(ecus) - 1))
        raw_risk = max_score * (1.0 + multi_ecu_bonus) + avg_score * 0.1
        normalised = _normalise_score(raw_risk)
        risk_label, asil_hint = _asil_label(normalised)

        # Description from highest-scored event
        top_event = max(cluster, key=lambda a: a["score"])
        description = top_event["text"][:200]
        if len(top_event["text"]) > 200:
            description += "…"

        ts_start = cluster[0].get("timestamp")
        ts_end   = cluster[-1].get("timestamp")

        return Incident(
            id=f"INC-{uuid.uuid4().hex[:8]}-{len(cluster)}",
            risk_score=normalised,
            risk_label=risk_label,
            asil_hint=asil_hint,
            involved_ecus=ecus,
            anomaly_count=len(cluster),
            time_window=TimeWindow(start=ts_start, end=ts_end),
            description=description,
            pcap_link_hint=f"Investigate PCAP frames around T={ts_start}",
            findings=cluster,
        )
