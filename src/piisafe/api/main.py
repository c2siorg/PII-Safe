from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from src.piisafe.models.schemas import (
    SanitizeRequest, SanitizeResponse,
    DetectRequest, DetectResponse, DetectedEntity,
)
from src.piisafe.detectors.pii_detector import detect, privacy_score
from src.piisafe.policies.sanitizer import sanitize, clear_session

app = FastAPI(
    title="PII-Safe",
    description="Middleware privacy plugin that detects, redacts, or pseudonymizes PII before it reaches an LLM.",
    version="0.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
def health():
    return {"status": "ok", "service": "pii-safe"}


@app.post("/detect", response_model=DetectResponse)
def detect_pii(request: DetectRequest):
    entities = detect(request.text)
    score = privacy_score(entities)
    return DetectResponse(
        entities=[DetectedEntity(**e) for e in entities],
        entity_count=len(entities),
        privacy_score=score,
    )


@app.post("/sanitize", response_model=SanitizeResponse)
def sanitize_pii(request: SanitizeRequest):
    entities = detect(request.text)
    score = privacy_score(entities)
    try:
        sanitized, transformations = sanitize(
            text=request.text,
            entities=entities,
            operation=request.operation or "analysis",
            policy_name=request.policy_file or "default",
            session_id=request.session_id,
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    return SanitizeResponse(
        original_length=len(request.text),
        sanitized_text=sanitized,
        entities_found=len(entities),
        privacy_score=score,
        transformations=transformations,
        session_id=request.session_id,
    )


@app.delete("/session/{session_id}")
def delete_session(session_id: str):
    clear_session(session_id)
    return {"status": "cleared", "session_id": session_id}
