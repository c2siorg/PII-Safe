from fastapi.testclient import TestClient

from pii_safe.api.main import app


client = TestClient(app)


def test_mcp_capabilities():
    response = client.get("/mcp/capabilities")
    assert response.status_code == 200
    data = response.json()
    assert any(tool["name"] == "sanitize_pii" for tool in data["tools"])


def test_mcp_sanitize_tool():
    payload = {
        "content": "User mike@example.com from 198.51.100.11",
        "operation": "analysis",
        "incident_id": "inc-mcp-1"
    }
    response = client.post("/mcp/tools/sanitize_pii", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["blocked"] is False
    assert "example.com" not in body["sanitized_content"]
