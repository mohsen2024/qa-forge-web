def test_get_llm_config(client):
    response = client.get("/api/settings/llm")
    assert response.status_code == 200
    data = response.json()
    assert "provider" in data
    assert "model" in data

def test_update_llm_config(client):
    new_config = {
        "provider": "ollama",
        "model": "llama3:8b",
        "base_url": "http://localhost:11434"
    }
    response = client.post("/api/settings/llm", json=new_config)
    assert response.status_code == 200
    assert response.json()["status"] == "updated"

    # Verify update
    response = client.get("/api/settings/llm")
    assert response.json()["model"] == "llama3:8b"

def test_get_llm_status(client):
    response = client.get("/api/settings/llm/status")
    assert response.status_code == 200
    data = response.json()
    assert "connected" in data
    assert "provider" in data
