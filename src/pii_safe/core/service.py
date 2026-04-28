from __future__ import annotations

from collections import defaultdict
from copy import deepcopy
from typing import Any

from pii_safe.config import settings
from pii_safe.core.models import Action, SanitizeResponse, TransformationRecord
from pii_safe.detectors.schema_detector import detect_schema_aware
from pii_safe.policies.engine import PolicyEngine
from pii_safe.storage.cache import InMemoryCache, RedisCache
from pii_safe.storage.sqlite_store import SQLiteStore
from pii_safe.utils.security import CryptoBox, stable_hash


class PiiSafeService:
    def __init__(self, db_path: str | None = None):
        self.policy_engine = PolicyEngine(settings.resolved_policy_path)
        self.store = SQLiteStore(db_path or settings.db_path, CryptoBox(settings.encryption_key))
        self.cache = InMemoryCache()
        if settings.redis_url:
            try:
                import redis

                self.cache = RedisCache(redis.Redis.from_url(settings.redis_url, decode_responses=True))
            except Exception:
                self.cache = InMemoryCache()

    def detect(self, content: Any):
        return detect_schema_aware(content)

    def sanitize(self, content: Any, operation: str, incident_id: str) -> SanitizeResponse:
        working = deepcopy(content)
        grouped = defaultdict(list)
        for finding in detect_schema_aware(content):
            grouped[finding.field_path].append(finding)

        transformations: list[TransformationRecord] = []
        deny_reason: str | None = None
        blocked = False

        for field_path, findings in grouped.items():
            findings.sort(key=lambda f: f.start, reverse=True)
            current_value = self._read_path(working, field_path)
            if not isinstance(current_value, str):
                continue

            new_value = current_value
            for f in findings:
                decision = self.policy_engine.decide(operation, f.entity_type, f.field_path)
                transformed: str | None = None

                if decision.action == Action.block:
                    blocked = True
                    deny_reason = (
                        f"Blocked by policy for context '{operation}': entity '{f.entity_type}' in '{f.field_path}'"
                    )
                    transformed = None
                elif decision.action == Action.redact:
                    transformed = f"[{f.entity_type}]"
                elif decision.action == Action.pseudonymize:
                    transformed = self._get_or_create_token_cached(incident_id, f.entity_type, f.text)

                if transformed is not None:
                    new_value = new_value[: f.start] + transformed + new_value[f.end :]

                transformations.append(
                    TransformationRecord(
                        entity_type=f.entity_type,
                        action=decision.action,
                        field_path=f.field_path,
                        original=f.text,
                        transformed=transformed,
                        score=f.score,
                    )
                )

            if field_path == "text":
                working = new_value
            else:
                self._write_path(working, field_path, new_value)

        score = self._privacy_score(transformations)
        payload = content if blocked else working
        audit_id = self.store.write_audit(
            incident_id=incident_id,
            context=operation,
            risk_score=score,
            blocked=blocked,
            deny_reason=deny_reason,
            sanitized_payload=payload,
            transformations=transformations,
        )

        return SanitizeResponse(
            sanitized_content=payload,
            privacy_score=score,
            blocked=blocked,
            deny_reason=deny_reason,
            audit_id=audit_id,
            transformations=transformations,
        )

    def reidentify(self, incident_id: str, token: str) -> str | None:
        return self.store.reidentify(incident_id=incident_id, token=token)

    def get_audit(self, audit_id: str):
        return self.store.fetch_audit(audit_id)

    def clear_incident(self, incident_id: str) -> None:
        self.store.clear_incident_tokens(incident_id)

    def _privacy_score(self, transformations: list[TransformationRecord]) -> float:
        if not transformations:
            return 0.0
        weights = {
            "SSN": 1.0,
            "CREDIT_CARD": 1.0,
            "EMAIL": 0.7,
            "PHONE": 0.7,
            "IP_ADDRESS": 0.6,
            "PERSON": 0.5,
            "USERNAME": 0.4,
            "CUSTOMER_ID": 0.6,
        }
        total = sum(weights.get(t.entity_type, 0.3) for t in transformations)
        return round(min(1.0, total / 5.0), 3)

    def _get_or_create_token_cached(self, incident_id: str, entity_type: str, value: str) -> str:
        cache_key = f"token:{incident_id}:{entity_type}:{stable_hash(value)}"
        cached = self.cache.get(cache_key)
        if cached:
            return cached
        token = self.store.get_or_create_token(incident_id, entity_type, value)
        self.cache.set(cache_key, token)
        return token

    def _read_path(self, data: Any, field_path: str) -> Any:
        if field_path == "text":
            return data
        cursor = data
        parts = self._split_path(field_path)
        for key in parts:
            if isinstance(key, int):
                cursor = cursor[key]
            else:
                cursor = cursor[key]
        return cursor

    def _write_path(self, data: Any, field_path: str, value: Any) -> None:
        if field_path == "text":
            return
        parts = self._split_path(field_path)
        cursor = data
        for key in parts[:-1]:
            cursor = cursor[key]
        last = parts[-1]
        cursor[last] = value

    def _split_path(self, field_path: str) -> list[Any]:
        parts: list[Any] = []
        token = ""
        i = 0
        while i < len(field_path):
            ch = field_path[i]
            if ch == ".":
                if token:
                    parts.append(token)
                    token = ""
            elif ch == "[":
                if token:
                    parts.append(token)
                    token = ""
                end = field_path.index("]", i)
                parts.append(int(field_path[i + 1 : end]))
                i = end
            else:
                token += ch
            i += 1
        if token:
            parts.append(token)
        return parts
