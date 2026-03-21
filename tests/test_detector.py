from pii_safe.detector import PIIDetector

detector = PIIDetector()

def test_email_detection():
    text = "contact me at sri@gmail.com"
    results = detector.detect(text)
    types = [r["type"] for r in results]
    assert "EMAIL" in types

def test_phone_detection():
    text = "my number is +91 98765 43210"
    results = detector.detect(text)
    types = [r["type"] for r in results]
    assert "PHONE" in types

def test_person_detection():
    text = "my name is John Smith"
    results = detector.detect(text)
    types = [r["type"] for r in results]
    assert "PERSON" in types

def test_multiple_pii():
    text = "Hi I am Sri, email me at sri@gmail.com or call +91 98765 43210"
    results = detector.detect(text)
    types = [r["type"] for r in results]
    assert "EMAIL" in types
    assert "PHONE" in types