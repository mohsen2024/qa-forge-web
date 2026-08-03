import pytest
from unittest.mock import patch

def test_arxml_status(client):
    response = client.get("/api/arxml/status")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"

def test_arxml_analyze_invalid_extension(client):
    response = client.post(
        "/api/arxml/analyze",
        files={"file": ("test.txt", b"dummy content", "text/plain")}
    )
    assert response.status_code == 200
    assert "error" in response.json()
    assert "Invalid file format" in response.json()["error"]

@patch("backend.routers.arxml.ArxmlAnalyzer.analyze_arxml")
def test_arxml_analyze_valid_mock(mock_analyze, client):
    # Mocking massive structural file parsing safely for unit tests
    mock_analyze.return_value = {
        "summary": {"total_frames_parsed": 1, "total_signals_parsed": 1},
        "network_nodes": [{
            "name": "Engine_ECU_Control",
            "byte_length": 8,
            "signals": [{
                "name": "Engine_RPM",
                "start_bit": 12,
                "reference_path": "/Global/Signals/Engine_RPM_Limit"
            }]
        }]
    }
    
    response = client.post(
        "/api/arxml/analyze",
        # Simulating standard ARXML upload properties
        files={"file": ("database.arxml", b"<AUTOSAR></AUTOSAR>", "application/xml")}
    )
    
    assert response.status_code == 200
    data = response.json()
    assert "error" not in data
    assert "summary" in data
    assert data["network_nodes"][0]["name"] == "Engine_ECU_Control"
    assert data["network_nodes"][0]["signals"][0]["name"] == "Engine_RPM"
