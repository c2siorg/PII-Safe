from __future__ import annotations

from pii_safe.core.models import EntityFinding


def detect_presidio_entities(text: str, field_path: str) -> list[EntityFinding]:
    try:
        from presidio_analyzer import AnalyzerEngine
    except Exception as exc:
        raise RuntimeError("Presidio is not installed. Install with `pip install presidio-analyzer`.") from exc

    engine = AnalyzerEngine()
    results = engine.analyze(text=text, language="en")
    findings: list[EntityFinding] = []
    for r in results:
        findings.append(
            EntityFinding(
                entity_type=str(r.entity_type),
                text=text[r.start : r.end],
                start=r.start,
                end=r.end,
                score=float(r.score),
                field_path=field_path,
            )
        )
    return findings
