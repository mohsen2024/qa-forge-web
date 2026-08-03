def test_generate_text_input(client):
    response = client.post(
        "/api/test-gen/generate",
        data={
            "content": "A simple login endpoint",
            "input_type": "text",
            "framework": "pytest",
            "max_cases": 2
        }
    )
    assert response.status_code == 200
    data = response.json()
    assert "job_id" in data
    assert data["status"] == "running"

    job_id = data["job_id"]
    
    # Check job status immediately
    status_response = client.get(f"/api/test-gen/job/{job_id}")
    assert status_response.status_code == 200
    status_data = status_response.json()
    assert status_data["id"] == job_id
    assert status_data["status"] in ["running", "done", "error", "pending"]

def test_generate_missing_input(client):
    response = client.post("/api/test-gen/generate")
    assert response.status_code == 200
    assert response.json()["error"] == "Provide either a file or natural language instructions."
