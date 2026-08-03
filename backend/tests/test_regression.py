import pytest
from fastapi.testclient import TestClient

def test_regression_status(client):
    response = client.get("/api/regression/status")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"

def test_regression_analyze_invalid_extension(client):
    response = client.post(
        "/api/regression/analyze",
        files={"file": ("test.png", b"dummy content", "image/png")}
    )
    assert response.status_code == 200
    assert "error" in response.json()
    assert "Invalid file format" in response.json()["error"]

def test_regression_analyze_valid_ast(client):
    dummy_py = b'''
import unittest

def test_procedural_math():
    """Checks basic math operations."""
    assert 1 + 1 == 2

class TestDatabase(unittest.TestCase):
    def test_connection(self):
        """Ensures the DB connection object boots cleanly."""
        pass
        
    def helper_function(self):
        # Should not be detected as it does not start with test_
        pass
        
    def test_schema(self):
        pass
'''
    
    response = client.post(
        "/api/regression/analyze",
        files={"file": ("test_suite.py", dummy_py, "text/x-python")}
    )
    
    assert response.status_code == 200
    data = response.json()
    
    assert "error" not in data
    assert "summary" in data
    assert data["summary"]["total_suites"] == 1
    assert data["summary"]["total_tests_discovered"] == 3  # one standalone, two in class
    
    # Verify procedural mapping
    assert len(data["standalone"]) == 1
    assert data["standalone"][0]["name"] == "test_procedural_math"
    
    # Verify OO class mapping
    assert len(data["suites"]) == 1
    suite = data["suites"][0]
    assert suite["suite_name"] == "TestDatabase"
    assert len(suite["tests"]) == 2
    assert suite["tests"][0]["name"] == "test_connection"
    assert "DB connection" in suite["tests"][0]["description"]
