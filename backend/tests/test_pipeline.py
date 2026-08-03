def test_pipeline_status(client):
    response = client.get("/api/pipeline/status")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"
