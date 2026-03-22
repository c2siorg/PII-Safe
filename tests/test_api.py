from fastapi.testclient import TestClient
from src.piisafe.api.main import app

client = TestClient(app)


def test_health():
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_detect_endpoint():
    r = client.post("/detect", json={"text": "Email me at test@example.com"})
    assert r.status_code == 200
    data = r.json()
    assert data["entity_count"] >= 1
    assert any(e["entity_type"] == "EMAIL" for e in data["entities"])


def test_sanitize_analysis():
    r = client.post("/sanitize", json={
        "text": "Contact john@example.com, SSN 123-45-6789",
        "operation": "analysis",
        "session_id": "api001"
    })
    assert r.status_code == 200
    data = r.json()
    assert "john@example.com" not in data["sanitized_text"]
    assert "123-45-6789" not in data["sanitized_text"]
    assert data["entities_found"] >= 2


def test_sanitize_block_returns_400():
    r = client.post("/sanitize", json={
        "text": "Exporting SSN 999-99-9999",
        "operation": "export",
        "session_id": "api002"
    })
    assert r.status_code == 400


def test_delete_session():
    r = client.delete("/session/api001")
    assert r.status_code == 200
    assert r.json()["session_id"] == "api001"
