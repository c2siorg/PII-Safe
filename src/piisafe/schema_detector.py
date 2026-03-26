"""Schema-aware JSON PII detection with field-name context boosting.

Recursively traverses JSON structures (dicts, lists), scanning each string
value for PII using Presidio. Field names are analyzed for semantic context
to boost or suppress detection confidence.

Example:
    detector = SchemaDetector()
    result = detector.detect({
        "customer": {"email": "john@example.com", "notes": "Regular client"}
    })
    for field in result.fields_with_pii:
        print(f"{field.path}: {field.entities}")
"""

from __future__ import annotations

from presidio_analyzer import AnalyzerEngine
from presidio_analyzer.nlp_engine import NlpEngineProvider

from piisafe.field_context import compute_context_boost
from piisafe.models import EntityDetection, FieldDetection, SchemaDetectionResult


class SchemaDetector:
    """Detects PII in structured JSON with field-name context boosting."""

    def __init__(
        self,
        languages: list[str] | None = None,
        model: str = "en_core_web_sm",
        score_threshold: float = 0.3,
    ):
        self._languages = languages or ["en"]
        self._score_threshold = score_threshold
        provider = NlpEngineProvider(
            nlp_configuration={
                "nlp_engine_name": "spacy",
                "models": [{"lang_code": "en", "model_name": model}],
            }
        )
        self._analyzer = AnalyzerEngine(nlp_engine=provider.create_engine())

    def detect(self, data: dict, language: str = "en") -> SchemaDetectionResult:
        """Detect PII across all string fields in a JSON-like dict.

        Recursively traverses nested dicts and lists. Non-string values
        (int, bool, None, float) are skipped. Each string value is scanned
        independently with Presidio, and field-name context boosting is
        applied to adjust confidence scores.
        """
        fields: list[FieldDetection] = []
        self._traverse(data, "", fields, language)
        return SchemaDetectionResult(fields=fields)

    def _traverse(
        self,
        node: dict | list,
        prefix: str,
        fields: list[FieldDetection],
        language: str,
    ) -> None:
        """Recursively walk a JSON structure, scanning string values."""
        if isinstance(node, dict):
            for key, value in node.items():
                path = f"{prefix}.{key}" if prefix else key
                if isinstance(value, str):
                    detection = self._scan_field(path, key, value, language)
                    fields.append(detection)
                elif isinstance(value, dict):
                    self._traverse(value, path, fields, language)
                elif isinstance(value, list):
                    self._traverse_list(value, path, fields, language)

    def _traverse_list(
        self,
        items: list,
        prefix: str,
        fields: list[FieldDetection],
        language: str,
    ) -> None:
        """Traverse list items, indexing paths as field[0], field[1], etc."""
        for i, item in enumerate(items):
            path = f"{prefix}[{i}]"
            if isinstance(item, dict):
                self._traverse(item, path, fields, language)
            elif isinstance(item, str):
                leaf_name = prefix.rsplit(".", 1)[-1] if "." in prefix else prefix
                detection = self._scan_field(path, leaf_name, item, language)
                fields.append(detection)
            elif isinstance(item, list):
                self._traverse_list(item, path, fields, language)

    def _scan_field(
        self, path: str, field_name: str, value: str, language: str
    ) -> FieldDetection:
        """Scan a single string value for PII with context boosting."""
        results = self._analyzer.analyze(
            text=value,
            language=language,
            score_threshold=self._score_threshold,
        )

        # Resolve overlaps: keep highest-confidence entity per span
        results = sorted(results, key=lambda r: (r.start, -r.score))
        filtered = []
        for r in results:
            if filtered and r.start < filtered[-1].end:
                if r.score > filtered[-1].score:
                    filtered[-1] = r
                continue
            filtered.append(r)

        # Build EntityDetection objects with context boosting
        entities = []
        for r in filtered:
            boost = compute_context_boost(field_name, r.entity_type)
            entities.append(
                EntityDetection(
                    entity_type=r.entity_type,
                    text=value[r.start : r.end],
                    start=r.start,
                    end=r.end,
                    confidence=r.score,
                    context_boost=boost,
                )
            )

        return FieldDetection(path=path, value=value, entities=entities)
