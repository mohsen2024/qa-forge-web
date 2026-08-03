import pytest
from unittest.mock import patch

def test_pcap_status(client):
    response = client.get("/api/pcap/status")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"

def test_pcap_analyze_invalid_extension(client):
    response = client.post(
        "/api/pcap/analyze",
        files={"file": ("test.txt", b"dummy content", "text/plain")}
    )
    assert response.status_code == 200
    assert "error" in response.json()
    assert "Invalid file format" in response.json()["error"]

@patch("backend.routers.pcap.PcapAnalyzer.analyze_pcap")
def test_pcap_analyze_valid_mock(mock_analyze, client):
    # We mock the Scapy engine because generating raw PCAP binaries in text 
    # for a unit test is highly error-prone.
    mock_analyze.return_value = {
        "summary": {"total_packets_parsed": 1, "unique_conversations": 1},
        "conversations": [{"interaction": "192.168.0.1 <-> 192.168.0.2", "count": 1, "bytes": 64}],
        "packets": [{
            "id": 1, 
            "time": 0.0, 
            "src_ip": "192.168.0.1", 
            "dst_ip": "192.168.0.2", 
            "protocol": "TCP", 
            "length": 64, 
            "auto_type": "DoIP", 
            "info": "Diagnostic over IP Payload"
        }]
    }
    
    response = client.post(
        "/api/pcap/analyze",
        files={"file": ("traffic.pcapng", b"fake pcap byte stream", "application/octet-stream")}
    )
    
    assert response.status_code == 200
    data = response.json()
    assert "error" not in data
    assert "summary" in data
    assert data["packets"][0]["auto_type"] == "DoIP"
