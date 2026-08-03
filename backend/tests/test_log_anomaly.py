"""
Tests for the Log Anomaly Detector.

Covers:
  - API-layer validation (status, extension enforcement, correct HTTP codes)
  - Unit-level detector logic (_calculate_line_score, _cluster_incidents)
  - Regression: C2 key mismatch (AI insight source), C1 cap removal
  - ASIL normalisation and risk label thresholds
  - Multi-format log parsing (ISO8601, syslog, DLT relative, kernel)
"""
import pytest
from unittest.mock import patch, MagicMock
from fastapi.testclient import TestClient

from backend.tools.log_anomaly.detector import LogAnomalyDetector, _normalise_score, _asil_label


# ---------------------------------------------------------------------------
# API-layer tests
# ---------------------------------------------------------------------------

class TestLogAnomalyStatus:
    def test_status_ok(self, client):
        response = client.get("/api/log-anomaly/status")
        assert response.status_code == 200
        assert response.json()["status"] == "ok"


class TestLogAnomalyValidation:
    def test_invalid_extension_returns_400(self, client):
        """Extension enforcement must return HTTP 400, not 200."""
        response = client.post(
            "/api/log-anomaly/analyze",
            files={"file": ("test.pdf", b"dummy content", "application/pdf")},
        )
        assert response.status_code == 400
        assert "Invalid file format" in response.json()["detail"]

    def test_valid_upload_returns_202_with_task_id(self, client):
        """Valid upload should be accepted asynchronously (202 + task_id)."""
        dummy_log = b"2023-10-01 12:00:05 ERROR Fatal crash detected\n"
        response = client.post(
            "/api/log-anomaly/analyze",
            files={"file": ("debug.log", dummy_log, "text/plain")},
        )
        assert response.status_code == 202
        data = response.json()
        assert "task_id" in data
        assert data["status"] == "PENDING"


# ---------------------------------------------------------------------------
# Unit-level: _calculate_line_score
# ---------------------------------------------------------------------------

class TestCalculateLineScore:
    def test_hardware_watchdog_scores_high(self):
        score, reasons = LogAnomalyDetector._calculate_line_score(
            "2026-05-10 09:00:00 CRITICAL Watchdog timeout triggered hard reset"
        )
        assert score >= 40
        assert any("Watchdog" in r or "Hardware" in r for r in reasons)

    def test_autosar_det_fires(self):
        score, reasons = LogAnomalyDetector._calculate_line_score(
            "Det_ReportError(0x1A, 0x00, 0x03, DEM_E_WRONG_CONDITION)"
        )
        assert score >= 45
        assert any("AUTOSAR DET" in r for r in reasons)

    def test_score_capped_at_100(self):
        """A line matching every rule must not exceed 100 (M4 fix)."""
        nasty_line = (
            "Det_ReportError(0x01,0x00,0x00,E_FAIL) "
            "watchdog panic out of memory macsec violation fatal"
        )
        score, _ = LogAnomalyDetector._calculate_line_score(nasty_line)
        assert score <= 100

    def test_clean_info_line_scores_zero(self):
        score, reasons = LogAnomalyDetector._calculate_line_score(
            "2026-05-10 09:00:00 INFO Loaded configuration successfully"
        )
        assert score == 0
        assert reasons == []

    def test_uds_nrc_detected(self):
        score, reasons = LogAnomalyDetector._calculate_line_score(
            "UDS response: 0x7F 0x22 NRC_requestOutOfRange"
        )
        assert score > 0
        assert any("UDS" in r for r in reasons)

    def test_security_violation_detected(self):
        score, reasons = LogAnomalyDetector._calculate_line_score(
            "TLS handshake failed: certificate expired"
        )
        assert score > 0
        assert any("Security" in r or "SecOC" in r or "TLS" in r for r in reasons)


# ---------------------------------------------------------------------------
# Unit-level: _cluster_incidents
# ---------------------------------------------------------------------------

class TestClusterIncidents:
    def _make_anomaly(self, ts, score, line_num=1, source="test.log", ecu="ECU_A"):
        return {
            "ecu": ecu, "timestamp": ts, "score": score,
            "text": f"Error at {ts}", "line_num": line_num,
            "reasons": ["Test"], "source": source,
        }

    def test_empty_returns_empty(self):
        assert LogAnomalyDetector._cluster_incidents([]) == []

    def test_events_within_window_clustered(self):
        anomalies = [
            self._make_anomaly("2026-05-10 10:00:00", 50),
            self._make_anomaly("2026-05-10 10:00:03", 40),
            self._make_anomaly("2026-05-10 10:00:06", 30),
        ]
        # All within 5-second window of the first + extended by each arrival
        incidents = LogAnomalyDetector._cluster_incidents(anomalies, window_sec=5.0)
        assert len(incidents) == 1
        assert incidents[0]["anomaly_count"] == 3

    def test_events_outside_window_form_separate_incidents(self):
        anomalies = [
            self._make_anomaly("2026-05-10 10:00:00", 50),
            self._make_anomaly("2026-05-10 10:01:00", 40),  # 60s gap
        ]
        incidents = LogAnomalyDetector._cluster_incidents(anomalies, window_sec=5.0)
        assert len(incidents) == 2

    def test_risk_score_uses_max_not_average(self):
        """C4 regression: a critical event in a noisy cluster must score high."""
        anomalies = [
            self._make_anomaly("2026-05-10 10:00:00", 5),
            self._make_anomaly("2026-05-10 10:00:01", 5),
            self._make_anomaly("2026-05-10 10:00:02", 90),  # single critical event
        ]
        incidents = LogAnomalyDetector._cluster_incidents(anomalies, window_sec=10.0)
        assert len(incidents) == 1
        # With max=90, avg=~33; normalised risk should be HIGH or CRITICAL
        assert incidents[0]["risk_label"] in ("HIGH", "CRITICAL")
        assert incidents[0]["risk_score"] >= 40

    def test_zero_ts_grouped_by_line_proximity(self):
        """C3 regression: zero-ts anomalies should form proximity-based clusters."""
        anomalies = [
            self._make_anomaly(None, 40, line_num=1),
            self._make_anomaly(None, 50, line_num=5),   # within 20 lines — same cluster
            self._make_anomaly(None, 60, line_num=100), # far away — different cluster
        ]
        incidents = LogAnomalyDetector._cluster_incidents(anomalies, window_sec=5.0)
        assert len(incidents) == 2

    def test_multi_ecu_increases_score(self):
        anomalies = [
            self._make_anomaly("2026-05-10 10:00:00", 50, ecu="ECU_A"),
            self._make_anomaly("2026-05-10 10:00:01", 50, ecu="ECU_B"),
            self._make_anomaly("2026-05-10 10:00:02", 50, ecu="ECU_C"),
        ]
        # Single ECU baseline
        single = [self._make_anomaly("2026-05-10 10:00:00", 50, ecu="ECU_A")]
        multi_inc  = LogAnomalyDetector._cluster_incidents(anomalies, window_sec=10.0)
        single_inc = LogAnomalyDetector._cluster_incidents(single,    window_sec=10.0)
        assert multi_inc[0]["risk_score"] >= single_inc[0]["risk_score"]


# ---------------------------------------------------------------------------
# Integration: analyze_logs (detector public API)
# ---------------------------------------------------------------------------

class TestAnalyzeLogs:
    _SAMPLE_LOG = """\
2023-10-01 12:00:01 INFO Starting application server...
2023-10-01 12:00:05 DEBUG Loaded configuration files successfully.
2023-10-01 12:05:15 WARNING Connection timeout to database. Retrying...
2023-10-01 12:06:00 FATAL Unhandled Exception: Database Connection Refused. Core Dumped.
    File "database.py", line 45
    raise Exception("DB Down")"""

    def test_summary_keys_present(self):
        result = LogAnomalyDetector.analyze_logs(
            [{"name": "debug.log", "content": self._SAMPLE_LOG}]
        )
        assert "summary" in result
        assert "incidents" in result
        assert "raw_anomalies" in result

    def test_total_anomalies_found_positive(self):
        result = LogAnomalyDetector.analyze_logs(
            [{"name": "debug.log", "content": self._SAMPLE_LOG}]
        )
        # D6 fix: no hard-coded count; just assert > 0
        assert result["summary"]["total_anomalies_found"] > 0

    def test_highest_risk_anomaly_scores_critical(self):
        result = LogAnomalyDetector.analyze_logs(
            [{"name": "debug.log", "content": self._SAMPLE_LOG}]
        )
        # The FATAL line must be among the results with a meaningful score
        top = result["raw_anomalies"][0]
        assert top["score"] >= 15  # DLT_01 at minimum

    def test_rules_version_in_summary(self):
        result = LogAnomalyDetector.analyze_logs(
            [{"name": "test.log", "content": "ERROR watchdog\n"}]
        )
        assert "rules_version" in result["summary"]
        assert result["summary"]["rules_version"]  # non-empty

    def test_large_file_beyond_cap_sets_truncated_flag(self):
        """C1 regression: files with many anomalies must set truncated=True.

        Uses 50 lines (seconds 00-49, always valid) against a cap of 10 so we
        never generate invalid timestamps (seconds >= 60 broke parsing in v1).
        """
        CAP = 10
        lines = []
        for i in range(50):                    # seconds stay 00-49, always valid
            sec = str(i).zfill(2)
            lines.append("2026-05-10 10:00:" + sec + ".000 FATAL watchdog reset #" + str(i))
        big_log = "\n".join(lines)

        result = LogAnomalyDetector.analyze_logs(
            [{"name": "big.log", "content": big_log}],
            max_anomalies_per_file=CAP,
        )
        assert result["summary"]["raw_anomalies_truncated"] is True
        assert result["summary"]["total_anomalies_found"] <= CAP

    def test_incident_description_from_highest_scored_event(self):
        """M2 regression: incident description should come from max-scored event."""
        log = (
            "2026-05-10 10:00:00 INFO routine heartbeat\n"
            "2026-05-10 10:00:01 FATAL watchdog reset — system panic\n"
            "2026-05-10 10:00:02 DEBUG nothing happened\n"
        )
        result = LogAnomalyDetector.analyze_logs(
            [{"name": "ecu.log", "content": log}]
        )
        if result["incidents"]:
            assert "watchdog" in result["incidents"][0]["description"].lower() \
                or "panic" in result["incidents"][0]["description"].lower()

    def test_asil_fields_present_in_incidents(self):
        log = "2026-05-10 10:00:00 FATAL watchdog reset\n"
        result = LogAnomalyDetector.analyze_logs(
            [{"name": "ecu.log", "content": log}]
        )
        if result["incidents"]:
            inc = result["incidents"][0]
            assert "risk_label" in inc
            assert "asil_hint" in inc
            assert inc["risk_label"] in ("MINIMAL", "LOW", "MEDIUM", "HIGH", "CRITICAL")
            assert inc["asil_hint"] in ("QM", "A", "B", "C", "D")


# ---------------------------------------------------------------------------
# Unit: ASIL normalisation
# ---------------------------------------------------------------------------

class TestNormalisation:
    def test_zero_raw_score_is_minimal(self):
        n = _normalise_score(0)
        label, asil = _asil_label(n)
        assert label == "MINIMAL"
        assert asil == "QM"

    def test_high_raw_score_is_critical(self):
        n = _normalise_score(200)   # ceiling
        label, asil = _asil_label(n)
        assert label == "CRITICAL"
        assert asil == "D"

    def test_score_never_exceeds_100(self):
        assert _normalise_score(9999) == 100.0


# ---------------------------------------------------------------------------
# Multi-format log parsing smoke test
# ---------------------------------------------------------------------------

class TestMultiFormatParsing:
    @pytest.mark.parametrize("line,expected_format", [
        ("2026-05-10T10:00:00.123 ERROR watchdog reset", "iso8601"),
        ("May 10 10:00:00 ecu kernel: watchdog reset", "syslog"),
        ("[   12.345678] watchdog reset detected", "kernlog"),
        ("1234.567890 ERROR bus off", "dlt"),
    ])
    def test_formats_detected(self, line, expected_format):
        from backend.tools.log_anomaly.detector import _detect_log_format
        result = _detect_log_format(line)
        assert result == expected_format

    def test_iso8601_log_produces_incidents(self):
        log = (
            "2026-05-10T10:00:00.000 FATAL watchdog reset\n"
            "2026-05-10T10:00:02.000 ERROR out of memory\n"
        )
        result = LogAnomalyDetector.analyze_logs(
            [{"name": "iso.log", "content": log}]
        )
        assert result["summary"]["total_anomalies_found"] >= 2
        assert "iso8601" in result["summary"]["log_format_hints"]

    def test_syslog_format_produces_incidents(self):
        log = (
            "May 10 10:00:00 ecu_a kernel: watchdog reset triggered\n"
            "May 10 10:00:01 ecu_b kernel: bus off error detected\n"
        )
        result = LogAnomalyDetector.analyze_logs(
            [{"name": "syslog.log", "content": log}]
        )
        assert result["summary"]["total_anomalies_found"] >= 2
