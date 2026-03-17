FAKE_DATA = {
    "EMAIL":        "user@example.com",
    "PHONE":        "+1-555-000-0000",
    "SSN":          "000-00-0000",
    "CREDIT_CARD":  "0000-0000-0000-0000",
    "IP_ADDRESS":   "0.0.0.0",
    "URL":          "https://example.com",
    "DATE_OF_BIRTH": "01/01/2000",
    "AADHAAR":      "0000 0000 0000",
    "PAN":          "AAAAA0000A",
}


class Redactor:
    """Replaces detected PII with labels or fake data."""

    def __init__(self, mode: str = "redact"):
        self.mode = mode

    def redact(self, text: str, entities: list) -> str:
        if not entities:
            return text

        result = []
        prev_end = 0

        for entity in entities:
            result.append(text[prev_end:entity.start])
            if self.mode == "pseudonymize":
                result.append(FAKE_DATA.get(entity.type, f"[{entity.type}]"))
            else:
                result.append(f"[{entity.type}]")
            prev_end = entity.end

        result.append(text[prev_end:])
        return "".join(result)
