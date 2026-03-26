"""Tests for schema-aware JSON PII detection."""

import pytest

from piisafe.schema_detector import SchemaDetector


@pytest.fixture
def detector() -> SchemaDetector:
    return SchemaDetector()


class TestFlatJSON:
    """Flat JSON objects with obvious PII fields."""

    def test_detects_email_in_email_field(self, detector: SchemaDetector):
        data = {"email": "john.doe@example.com"}
        result = detector.detect(data)
        field = result.get_field("email")
        assert field is not None
        assert field.has_pii
        assert any(e.entity_type == "EMAIL_ADDRESS" for e in field.entities)

    def test_detects_person_in_name_field(self, detector: SchemaDetector):
        data = {"name": "John Smith", "age": 30}
        result = detector.detect(data)
        field = result.get_field("name")
        assert field is not None
        assert field.has_pii
        assert any(e.entity_type == "PERSON" for e in field.entities)

    def test_skips_non_string_values(self, detector: SchemaDetector):
        data = {"count": 42, "active": True, "tags": None}
        result = detector.detect(data)
        assert result.total_entities == 0
        assert len(result.fields) == 0

    def test_clean_text_no_pii(self, detector: SchemaDetector):
        data = {"message": "Hello world"}
        result = detector.detect(data)
        field = result.get_field("message")
        assert field is not None
        assert not field.has_pii


class TestNestedJSON:
    """Nested objects and arrays."""

    def test_detects_pii_in_nested_object(self, detector: SchemaDetector):
        data = {
            "customer": {
                "contact": {
                    "email": "jane@example.com"
                }
            }
        }
        result = detector.detect(data)
        field = result.get_field("customer.contact.email")
        assert field is not None
        assert field.has_pii
        assert any(e.entity_type == "EMAIL_ADDRESS" for e in field.entities)

    def test_detects_pii_in_array_items(self, detector: SchemaDetector):
        data = {
            "contacts": [
                {"email": "alice@example.com"},
                {"email": "bob@example.com"},
            ]
        }
        result = detector.detect(data)
        field_0 = result.get_field("contacts[0].email")
        field_1 = result.get_field("contacts[1].email")
        assert field_0 is not None and field_0.has_pii
        assert field_1 is not None and field_1.has_pii


class TestContextBoosting:
    """Field-name context affects confidence."""

    def test_email_field_boosts_email_confidence(self, detector: SchemaDetector):
        data = {
            "email": "john@example.com",
            "notes": "Contact john@example.com for details",
        }
        result = detector.detect(data)
        email_field = result.get_field("email")
        notes_field = result.get_field("notes")

        assert email_field is not None and email_field.has_pii
        assert notes_field is not None and notes_field.has_pii

        email_entity = next(e for e in email_field.entities if e.entity_type == "EMAIL_ADDRESS")
        notes_entity = next(e for e in notes_field.entities if e.entity_type == "EMAIL_ADDRESS")

        # Email field name should get a positive context boost; notes field should not.
        # adjusted_confidence may clamp to 1.0 for both, so compare boost directly.
        assert email_entity.context_boost > notes_entity.context_boost

    def test_name_field_boosts_person_confidence(self, detector: SchemaDetector):
        data = {"name": "Alice Johnson"}
        result = detector.detect(data)
        field = result.get_field("name")
        assert field is not None
        person = next((e for e in field.entities if e.entity_type == "PERSON"), None)
        assert person is not None
        assert person.context_boost > 0

    def test_unrelated_field_no_boost(self, detector: SchemaDetector):
        data = {"description": "john@example.com"}
        result = detector.detect(data)
        field = result.get_field("description")
        assert field is not None
        email = next((e for e in field.entities if e.entity_type == "EMAIL_ADDRESS"), None)
        assert email is not None
        assert email.context_boost == 0.0


class TestEdgeCases:
    """Edge cases and robustness."""

    def test_empty_object(self, detector: SchemaDetector):
        result = detector.detect({})
        assert not result.has_pii
        assert result.total_entities == 0

    def test_multiple_pii_in_single_field(self, detector: SchemaDetector):
        data = {"info": "Contact John Smith at john@example.com or 555-123-4567"}
        result = detector.detect(data)
        field = result.get_field("info")
        assert field is not None
        assert field.entity_count >= 2
