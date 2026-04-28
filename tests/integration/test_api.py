from fastapi.testclient import TestClient

from pii_safe.api.main import app


client = TestClient(app)


def test_health_endpoint():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_sanitize_json_payload():
    payload = {
        "content": {
            "user": {
                "email": "jane@example.com",
                "ip": "203.0.113.55"
            }
        },
        "operation": "analysis",
        "incident_id": "inc-api-1"
    }
    response = client.post("/sanitize", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["blocked"] is False
    assert body["privacy_score"] > 0
    assert body["sanitized_content"]["user"]["email"].startswith("EMAIL_")
