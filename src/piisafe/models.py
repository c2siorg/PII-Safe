"""Data models for PII-Safe schema-aware detection."""

from __future__ import annotations

from pydantic import BaseModel, Field


class EntityDetection(BaseModel):
    """A single PII entity detected in a JSON field."""

    entity_type: str = Field(description="Entity type, e.g. EMAIL_ADDRESS, PERSON")
    text: str = Field(description="The detected PII text")
    start: int = Field(description="Start position within the field value")
    end: int = Field(description="End position within the field value")
    confidence: float = Field(ge=0.0, le=1.0, description="Detection confidence")
    context_boost: float = Field(
        default=0.0, description="Confidence adjustment from field-name context"
    )

    @property
    def adjusted_confidence(self) -> float:
        """Confidence after applying context boost, clamped to [0.0, 1.0]."""
        return max(0.0, min(1.0, self.confidence + self.context_boost))


class FieldDetection(BaseModel):
    """Detection results for a single JSON field."""

    path: str = Field(description="JSON path, e.g. 'customer.contact.email'")
    value: str = Field(description="Original field value that was scanned")
    entities: list[EntityDetection] = Field(default_factory=list)

    @property
    def has_pii(self) -> bool:
        return len(self.entities) > 0

    @property
    def entity_count(self) -> int:
        return len(self.entities)


class SchemaDetectionResult(BaseModel):
    """Aggregated detection results across all fields in a JSON document."""

    fields: list[FieldDetection] = Field(default_factory=list)

    @property
    def total_entities(self) -> int:
        return sum(f.entity_count for f in self.fields)

    @property
    def has_pii(self) -> bool:
        return any(f.has_pii for f in self.fields)

    @property
    def fields_with_pii(self) -> list[FieldDetection]:
        return [f for f in self.fields if f.has_pii]

    def get_field(self, path: str) -> FieldDetection | None:
        """Look up detection result by JSON path."""
        for f in self.fields:
            if f.path == path:
                return f
        return None
