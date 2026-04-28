from __future__ import annotations

from fastapi import Depends, FastAPI, Header, HTTPException

from pii_safe.config import settings
from pii_safe.core.models import (
    DetectRequest,
    DetectResponse,
    ReidentifyRequest,
    ReidentifyResponse,
    SanitizeRequest,
    SanitizeResponse,
)
from pii_safe.core.service import PiiSafeService
from pii_safe.mcp.server import router as mcp_router

app = FastAPI(
    title="PII-Safe",
    description="Privacy Guard for Agentic AI & MCP Workflows",
    version="0.1.0",
)
app.include_router(mcp_router)

_service = PiiSafeService()


def get_service() -> PiiSafeService:
    return _service


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": settings.app_name}


@app.post("/detect", response_model=DetectResponse)
def detect(request: DetectRequest, service: PiiSafeService = Depends(get_service)) -> DetectResponse:
    return DetectResponse(entities=service.detect(request.content))


@app.post("/sanitize", response_model=SanitizeResponse)
def sanitize(request: SanitizeRequest, service: PiiSafeService = Depends(get_service)) -> SanitizeResponse:
    return service.sanitize(request.content, request.operation, request.incident_id)


@app.get("/audit/{audit_id}")
def get_audit(audit_id: str, service: PiiSafeService = Depends(get_service)):
    audit = service.get_audit(audit_id)
    if not audit:
        raise HTTPException(status_code=404, detail="Audit not found")
    return audit


@app.post("/reidentify", response_model=ReidentifyResponse)
def reidentify(
    request: ReidentifyRequest,
    service: PiiSafeService = Depends(get_service),
    x_api_key: str = Header(default=""),
) -> ReidentifyResponse:
    if x_api_key != settings.reid_api_key:
        raise HTTPException(status_code=403, detail="Invalid re-identification key")
    original = service.reidentify(request.incident_id, request.token)
    if not original:
        raise HTTPException(status_code=404, detail="Token not found")
    return ReidentifyResponse(incident_id=request.incident_id, token=request.token, original_value=original)


@app.delete("/incident/{incident_id}")
def clear_incident(incident_id: str, service: PiiSafeService = Depends(get_service)):
    service.clear_incident(incident_id)
    return {"cleared": True, "incident_id": incident_id}
