import hashlib
from typing import Optional
from src.piisafe.policies.engine import PolicyEngine

_session_maps: dict[str, dict[str, str]] = {}
_session_counters: dict[str, dict[str, int]] = {}


def _get_pseudonym(text: str, entity_type: str, session_id: str) -> str:
    if session_id not in _session_maps:
        _session_maps[session_id] = {}
        _session_counters[session_id] = {}

    cache_key = f"{entity_type}::{text}"

    if cache_key not in _session_maps[session_id]:
        counter = _session_counters[session_id].get(entity_type, 0) + 1
        _session_counters[session_id][entity_type] = counter
        _session_maps[session_id][cache_key] = f"{entity_type}_{counter:02d}"

    return _session_maps[session_id][cache_key]


def sanitize(
    text: str,
    entities: list[dict],
    operation: str = "analysis",
    policy_name: str = "default",
    session_id: Optional[str] = None,
) -> tuple[str, list[dict]]:
    if not entities:
        return text, []

    if session_id is None:
        session_id = hashlib.md5(text[:64].encode()).hexdigest()[:8]

    engine = PolicyEngine(policy_name)
    transformations = []
    sorted_entities = sorted(entities, key=lambda x: x["start"], reverse=True)
    result = text

    for entity in sorted_entities:
        action = engine.resolve(entity["entity_type"], operation)
        original = entity["text"]
        replacement = original

        if action == "allow":
            pass
        elif action == "redact":
            replacement = f"[{entity['entity_type']}]"
        elif action == "pseudonymize":
            replacement = _get_pseudonym(original, entity["entity_type"], session_id)
        elif action == "block":
            raise ValueError(
                f"Blocked entity detected: {entity['entity_type']} "
                f"under operation '{operation}'. Request cannot be processed."
            )

        if action != "allow":
            result = result[: entity["start"]] + replacement + result[entity["end"]:]

        transformations.append({
            "original": original,
            "replacement": replacement,
            "entity_type": entity["entity_type"],
            "action": action,
            "start": entity["start"],
            "end": entity["end"],
        })

    return result, transformations


def clear_session(session_id: str):
    _session_maps.pop(session_id, None)
    _session_counters.pop(session_id, None)
