import re
from dataclasses import dataclass


@dataclass
class PIIEntity:
    type: str
    value: str
    start: int
    end: int


# Common PII patterns
PATTERNS = {
    "EMAIL":       r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b",
    "PHONE":       r"\b(\+?1[\s.-]?)?(\(?\d{3}\)?[\s.-]?)?\d{3}[\s.-]?\d{4}\b",
    "SSN":         r"\b\d{3}-\d{2}-\d{4}\b",
    "CREDIT_CARD": r"\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b",
    "IP_ADDRESS":  r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
    "URL":         r"https?://[^\s/$.?#].[^\s]*",
    "DATE_OF_BIRTH": r"\b(0[1-9]|1[0-2])[-/](0[1-9]|[12]\d|3[01])[-/](\d{4}|\d{2})\b",
    "AADHAAR":     r"\b\d{4}\s?\d{4}\s?\d{4}\b",  # India Aadhaar
    "PAN":         r"\b[A-Z]{5}\d{4}[A-Z]\b",     # India PAN card
}


class RegexDetector:
    """Detects PII using regular expressions."""

    def detect(self, text: str) -> list[PIIEntity]:
        entities = []
        for pii_type, pattern in PATTERNS.items():
            for match in re.finditer(pattern, text):
                entities.append(PIIEntity(
                    type=pii_type,
                    value=match.group(),
                    start=match.start(),
                    end=match.end()
                ))
        # Sort by position so redaction works correctly
        return sorted(entities, key=lambda e: e.start)
