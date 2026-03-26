"""Pydantic v2 models for schema-aware PII detection results."""

from __future__ import annotations

from pydantic import BaseModel, Field


class EntityDetection(BaseModel):
    """A single PII entity detected within a field value."""

    entity_type: str = Field(description="PII category, e.g. EMAIL_ADDRESS, PERSON, PHONE_NUMBER")
    text: str = Field(description="The matched text span")
    start: int = Field(ge=0, description="Start character offset in the field value")
    end: int = Field(ge=0, description="End character offset in the field value")
    score: float = Field(ge=0.0, le=1.0, description="Raw confidence score from the detector")
    context_score: float = Field(
        default=0.0, description="Boost/penalty from field-name context matching"
    )
    source: str = Field(
        default="spacy", description="Which detector produced this entity (spacy, regex, etc.)"
    )

    @property
    def adjusted_confidence(self) -> float:
        """Final confidence after applying field-context boost, clamped to [0, 1]."""
        return max(0.0, min(1.0, self.score + self.context_score))


class FieldDetection(BaseModel):
    """Detection results for a single field in a structured record."""

    field_name: str = Field(description="The original field name from the input record")
    text: str = Field(description="The field value that was scanned")
    entities: list[EntityDetection] = Field(default_factory=list)

    @property
    def has_pii(self) -> bool:
        """True if at least one entity was detected in this field."""
        return len(self.entities) > 0

    @property
    def entity_count(self) -> int:
        """Number of detected entities in this field."""
        return len(self.entities)


class SchemaDetectionResult(BaseModel):
    """Aggregated detection results across all fields in a structured record."""

    fields: list[FieldDetection] = Field(default_factory=list)

    @property
    def total_entities(self) -> int:
        """Total PII entities found across all fields."""
        return sum(f.entity_count for f in self.fields)

    @property
    def has_pii(self) -> bool:
        """True if any field contains detected PII."""
        return any(f.has_pii for f in self.fields)

    @property
    def fields_with_pii(self) -> list[FieldDetection]:
        """Return only the fields that contain at least one entity."""
        return [f for f in self.fields if f.has_pii]

    def get_field(self, field_name: str) -> FieldDetection | None:
        """Look up a field by name. Returns None if not found."""
        for f in self.fields:
            if f.field_name == field_name:
                return f
        return None
