from __future__ import annotations

from fastapi import APIRouter

from pii_safe.core.models import SanitizeRequest
from pii_safe.core.service import PiiSafeService

router = APIRouter(prefix="/mcp", tags=["mcp"])
service = PiiSafeService()


@router.get("/capabilities")
def capabilities():
    return {
        "server": "pii-safe-mcp-bridge",
        "tools": [
            {
                "name": "sanitize_pii",
                "description": "Sanitize PII in text or JSON payload before LLM usage",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "content": {},
                        "operation": {"type": "string"},
                        "incident_id": {"type": "string"},
                    },
                    "required": ["content"],
                },
            }
        ],
    }


@router.post("/tools/sanitize_pii")
def sanitize_tool(request: SanitizeRequest):
    return service.sanitize(request.content, request.operation, request.incident_id)
