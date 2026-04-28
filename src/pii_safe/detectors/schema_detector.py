from __future__ import annotations

from typing import Any

from pii_safe.config import settings
from pii_safe.core.models import EntityFinding
from pii_safe.detectors.presidio_detector import detect_presidio_entities
from pii_safe.detectors.regex_detector import detect_regex_entities


def detect_text(text: str, field_path: str) -> list[EntityFinding]:
    regex_findings = detect_regex_entities(text, field_path)
    if not settings.use_presidio:
        return regex_findings

    try:
        presidio_findings = detect_presidio_entities(text, field_path)
    except RuntimeError:
        return regex_findings

    merged = regex_findings + presidio_findings
    merged.sort(key=lambda f: (f.start, -f.score))
    out: list[EntityFinding] = []
    last_end = -1
    for item in merged:
        if item.start >= last_end:
            out.append(item)
            last_end = item.end
    return out


def detect_schema_aware(content: Any, path: str = "") -> list[EntityFinding]:
    findings: list[EntityFinding] = []

    if isinstance(content, str):
        return detect_text(content, path or "text")

    if isinstance(content, dict):
        for key, value in content.items():
            child_path = f"{path}.{key}" if path else key
            findings.extend(detect_schema_aware(value, child_path))
        return findings

    if isinstance(content, list):
        for idx, item in enumerate(content):
            child_path = f"{path}[{idx}]" if path else f"[{idx}]"
            findings.extend(detect_schema_aware(item, child_path))
        return findings

    return findings
