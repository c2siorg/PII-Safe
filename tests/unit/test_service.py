from pii_safe.core.service import PiiSafeService


def test_pseudonymization_is_stable_within_incident(tmp_path):
    service = PiiSafeService(db_path=str(tmp_path / "test.db"))

    text = "Contact john@example.com and john@example.com"
    result = service.sanitize(text, operation="analysis", incident_id="inc-1")

    assert "john@example.com" not in result.sanitized_content
    assert result.sanitized_content.count("EMAIL_01") == 2


def test_export_blocks_raw_email(tmp_path):
    service = PiiSafeService(db_path=str(tmp_path / "test.db"))

    result = service.sanitize("Send to john@example.com", operation="export", incident_id="inc-2")
    assert result.blocked is True
    assert result.deny_reason is not None
