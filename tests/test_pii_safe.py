import pytest
from pii_safe import PIISafe
from pii_safe.detectors.regex_detector import RegexDetector


@pytest.fixture
def safe():
    return PIISafe(mode="redact")


@pytest.fixture
def pseudonymizer():
    return PIISafe(mode="pseudonymize")


@pytest.fixture
def detector():
    return RegexDetector()


class TestDetector:
    def test_detects_email(self, detector):
        entities = detector.detect("Contact me at john@example.com please")
        assert any(e.type == "EMAIL" for e in entities)

    def test_detects_phone(self, detector):
        entities = detector.detect("Call me at 555-123-4567")
        assert any(e.type == "PHONE" for e in entities)

    def test_detects_ssn(self, detector):
        entities = detector.detect("My SSN is 123-45-6789")
        assert any(e.type == "SSN" for e in entities)

    def test_detects_credit_card(self, detector):
        entities = detector.detect("Card: 4111 1111 1111 1111")
        assert any(e.type == "CREDIT_CARD" for e in entities)

    def test_detects_ip_address(self, detector):
        entities = detector.detect("Server IP is 192.168.1.1")
        assert any(e.type == "IP_ADDRESS" for e in entities)

    def test_detects_indian_aadhaar(self, detector):
        entities = detector.detect("My Aadhaar is 1234 5678 9012")
        assert any(e.type == "AADHAAR" for e in entities)

    def test_detects_indian_pan(self, detector):
        entities = detector.detect("PAN card: ABCDE1234F")
        assert any(e.type == "PAN" for e in entities)

    def test_no_false_positives_on_clean_text(self, detector):
        entities = detector.detect("The weather is nice today.")
        assert len(entities) == 0


class TestRedactor:
    def test_redacts_email(self, safe):
        result = safe.process("Email: john@example.com")
        assert "[EMAIL]" in result
        assert "john@example.com" not in result

    def test_redacts_multiple_pii(self, safe):
        text = "Name: John, Email: john@gmail.com, Phone: 555-123-4567"
        result = safe.process(text)
        assert "john@gmail.com" not in result
        assert "555-123-4567" not in result

    def test_clean_text_unchanged(self, safe):
        text = "The quick brown fox jumps over the lazy dog."
        assert safe.process(text) == text

    def test_pseudonymize_mode(self, pseudonymizer):
        result = pseudonymizer.process("Email: john@example.com")
        assert "john@example.com" not in result
        assert "[EMAIL]" not in result  # pseudonymize gives fake data, not label

    def test_scan_returns_entities(self, safe):
        entities = safe.scan("Call 555-123-4567 or email test@example.com")
        types = [e.type for e in entities]
        assert "PHONE" in types
        assert "EMAIL" in types
