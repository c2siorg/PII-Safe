from src.piisafe.detectors.pii_detector import detect, privacy_score


def test_email_detected():
    entities = detect("Contact me at john.doe@example.com for details.")
    assert any(e["entity_type"] == "EMAIL" for e in entities)


def test_ssn_detected():
    entities = detect("My SSN is 123-45-6789.")
    assert any(e["entity_type"] == "SSN" for e in entities)


def test_ip_address_detected():
    entities = detect("The server is at 192.168.1.100.")
    assert any(e["entity_type"] == "IP_ADDRESS" for e in entities)


def test_aadhaar_detected():
    entities = detect("Aadhaar number: 1234 5678 9012")
    assert any(e["entity_type"] == "AADHAAR" for e in entities)


def test_pan_detected():
    entities = detect("PAN card: ABCDE1234F")
    assert any(e["entity_type"] == "PAN" for e in entities)


def test_no_high_risk_pii():
    entities = detect("The weather in London is nice today.")
    high_risk = [e for e in entities if e["entity_type"] in ("EMAIL", "SSN", "CREDIT_CARD", "AADHAAR", "PAN")]
    assert high_risk == []


def test_multiple_pii_types():
    text = "Email: test@test.com, SSN: 999-99-9999, IP: 10.0.0.1"
    entities = detect(text)
    types = {e["entity_type"] for e in entities}
    assert "EMAIL" in types
    assert "SSN" in types
    assert "IP_ADDRESS" in types


def test_privacy_score_zero():
    assert privacy_score([]) == 0.0


def test_privacy_score_high_risk():
    entities = detect("SSN: 123-45-6789")
    score = privacy_score(entities)
    assert score > 0.1


def test_no_duplicate_starts():
    text = "Call 123-456-7890 or email foo@bar.com"
    entities = detect(text)
    starts = [e["start"] for e in entities]
    assert len(starts) == len(set(starts))
