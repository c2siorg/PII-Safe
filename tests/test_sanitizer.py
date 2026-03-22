import pytest
from src.piisafe.detectors.pii_detector import detect
from src.piisafe.policies.sanitizer import sanitize, clear_session


def test_email_pseudonymized():
    text = "Contact john@example.com for help."
    entities = detect(text)
    result, _ = sanitize(text, entities, operation="analysis", session_id="t001")
    assert "john@example.com" not in result
    assert "EMAIL_01" in result
    clear_session("t001")


def test_ssn_redacted():
    text = "SSN is 123-45-6789."
    entities = detect(text)
    result, _ = sanitize(text, entities, operation="analysis", session_id="t002")
    assert "123-45-6789" not in result
    assert "[SSN]" in result
    clear_session("t002")


def test_same_email_same_pseudonym():
    text = "john@example.com contacted john@example.com again."
    entities = detect(text)
    result, _ = sanitize(text, entities, operation="analysis", session_id="t003")
    assert result.count("EMAIL_01") == 2
    clear_session("t003")


def test_export_redacts_email():
    text = "Export report for alice@company.com"
    entities = detect(text)
    result, transforms = sanitize(text, entities, operation="export", session_id="t004")
    assert "alice@company.com" not in result
    actions = {t["action"] for t in transforms if t["entity_type"] == "EMAIL"}
    assert "redact" in actions
    clear_session("t004")


def test_block_raises():
    text = "Exporting SSN 999-99-9999"
    entities = detect(text)
    with pytest.raises(ValueError, match="Blocked entity"):
        sanitize(text, entities, operation="export", session_id="t005")
    clear_session("t005")


def test_no_entities_returns_original():
    result, transforms = sanitize("No PII here.", [], session_id="t006")
    assert result == "No PII here."
    assert transforms == []
    clear_session("t006")


def test_transformations_have_required_keys():
    text = "email me@me.com"
    entities = detect(text)
    _, transforms = sanitize(text, entities, operation="analysis", session_id="t007")
    for t in transforms:
        assert "action" in t
        assert "entity_type" in t
        assert "original" in t
    clear_session("t007")
