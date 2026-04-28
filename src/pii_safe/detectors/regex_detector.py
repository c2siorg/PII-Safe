from __future__ import annotations

import re

from pii_safe.core.models import EntityFinding


PATTERNS: dict[str, re.Pattern[str]] = {
    "EMAIL": re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
    "IP_ADDRESS": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "PHONE": re.compile(r"(?:\+?\d{1,3}[\s\-]?)?(?:\(?\d{3}\)?[\s\-]?)\d{3}[\s\-]?\d{4}\b"),
    "SSN": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "CREDIT_CARD": re.compile(r"\b(?:\d[ -]*?){13,16}\b"),
    "USERNAME": re.compile(r"\buser(?:name)?[:=\s]+([a-zA-Z0-9_.\-]{3,})\b", re.IGNORECASE),
    "CUSTOMER_ID": re.compile(r"\b(?:cust|customer|account)[-_ ]?id[:=\s]+([A-Za-z0-9\-]{4,})\b", re.IGNORECASE),
}


def detect_regex_entities(text: str, field_path: str) -> list[EntityFinding]:
    findings: list[EntityFinding] = []
    for entity_type, pattern in PATTERNS.items():
        for match in pattern.finditer(text):
            value = match.group(1) if match.lastindex else match.group(0)
            start = match.start(1) if match.lastindex else match.start(0)
            end = match.end(1) if match.lastindex else match.end(0)
            findings.append(
                EntityFinding(
                    entity_type=entity_type,
                    text=value,
                    start=start,
                    end=end,
                    score=0.8,
                    field_path=field_path,
                )
            )

    findings.sort(key=lambda f: (f.start, -(f.end - f.start)))
    deduped: list[EntityFinding] = []
    last_end = -1
    for item in findings:
        if item.start >= last_end:
            deduped.append(item)
            last_end = item.end
    return deduped
