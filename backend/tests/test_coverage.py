import pytest
import io
from fastapi.testclient import TestClient

def test_coverage_status(client):
    response = client.get("/api/coverage/status")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"

def test_coverage_analyze_invalid_extension(client):
    response = client.post(
        "/api/coverage/analyze",
        files={"file": ("test.txt", b"dummy content", "text/plain")}
    )
    assert response.status_code == 200
    assert "error" in response.json()
    assert "Invalid file format" in response.json()["error"]

def test_coverage_analyze_valid_xml(client):
    dummy_xml = b"""<?xml version="1.0" ?>
    <coverage branch-rate="0.5" branches-covered="1" branches-valid="2" complexity="0" line-rate="0.25" lines-covered="1" lines-valid="4" timestamp="12345" version="6.2">
        <sources>
            <source>/project</source>
        </sources>
        <packages>
            <package branch-rate="0.5" complexity="0" line-rate="0.25" name="my_package">
                <classes>
                    <class branch-rate="0.5" complexity="0" filename="my_package/file1.py" line-rate="0.25" name="file1.py">
                        <lines>
                            <line hits="1" number="1"/>
                            <line hits="0" number="2"/>
                            <line hits="0" number="3"/>
                            <line hits="0" number="4"/>
                        </lines>
                    </class>
                </classes>
            </package>
        </packages>
    </coverage>
    """
    
    response = client.post(
        "/api/coverage/analyze",
        files={"file": ("coverage.xml", dummy_xml, "application/xml")}
    )
    
    assert response.status_code == 200
    data = response.json()
    
    # Verify parsing and transformations
    assert "error" not in data
    assert "summary" in data
    assert data["summary"]["line_rate"] == 0.25
    
    assert "treemap" in data
    assert data["treemap"]["type"] == "treemap"
    assert "All Files" in data["treemap"]["labels"]
    
    assert "gaps" in data
    assert len(data["gaps"]) == 1
    assert data["gaps"][0]["filename"] == "my_package/file1.py"
    assert data["gaps"][0]["missing_lines"] == "2, 3, 4"
