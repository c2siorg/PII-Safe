from pydantic import BaseModel
from typing import Optional


class DetectedEntity(BaseModel):
    text: str
    entity_type: str
    start: int
    end: int
    score: float


class SanitizeRequest(BaseModel):
    text: str
    operation: Optional[str] = "analysis"
    policy_file: Optional[str] = "default"
    session_id: Optional[str] = None


class SanitizeResponse(BaseModel):
    original_length: int
    sanitized_text: str
    entities_found: int
    privacy_score: float
    transformations: list[dict]
    session_id: Optional[str] = None


class DetectRequest(BaseModel):
    text: str


class DetectResponse(BaseModel):
    entities: list[DetectedEntity]
    entity_count: int
    privacy_score: float
