from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class Action(str, Enum):
    allow = "allow"
    redact = "redact"
    pseudonymize = "pseudonymize"
    block = "block"


class EntityFinding(BaseModel):
    entity_type: str
    text: str
    start: int
    end: int
    score: float = 0.5
    field_path: str = "text"


class TransformationRecord(BaseModel):
    entity_type: str
    action: Action
    field_path: str
    original: str
    transformed: str | None
    score: float


class SanitizeRequest(BaseModel):
    content: Any
    operation: str = "analysis"
    incident_id: str = "default"


class DetectRequest(BaseModel):
    content: Any


class DetectResponse(BaseModel):
    entities: list[EntityFinding]


class SanitizeResponse(BaseModel):
    sanitized_content: Any
    privacy_score: float
    blocked: bool = False
    deny_reason: str | None = None
    audit_id: str
    transformations: list[TransformationRecord] = Field(default_factory=list)


class ReidentifyRequest(BaseModel):
    incident_id: str
    token: str


class ReidentifyResponse(BaseModel):
    incident_id: str
    token: str
    original_value: str
