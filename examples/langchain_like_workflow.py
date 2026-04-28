"""Simple agentic-style workflow simulation for integration testing.

This script emulates how an agent tool-call payload can be sanitized before
being sent to an LLM or downstream tool.
"""

from pii_safe.core.service import PiiSafeService


if __name__ == "__main__":
    service = PiiSafeService()

    tool_payload = {
        "metadata": {"tenant_id": "TENANT-ABC", "case_id": "case-12"},
        "request": {
            "reporter": "Sam Carter",
            "email": "sam.carter@example.com",
            "source_ip": "198.51.100.99",
            "description": "Please call me at +1 202-555-0188",
        },
    }

    result = service.sanitize(tool_payload, operation="analysis", incident_id="incident-12")

    print("Blocked:", result.blocked)
    print("Score:", result.privacy_score)
    print("Sanitized:", result.sanitized_content)
    print("Audit ID:", result.audit_id)
