"""Field-name context analysis for confidence boosting.

Maps field-name patterns to expected PII entity types. When a field name
semantically matches a detected entity type, confidence is boosted. When
there's a mismatch (e.g., a 'company_name' field containing what looks
like a person name), confidence is suppressed.
"""

from __future__ import annotations

import re

# Maps regex patterns (matched against field names) to expected entity types.
# Used to boost confidence when field semantics align with detected PII.
FIELD_CONTEXT_MAP: dict[str, list[str]] = {
    r"e[-_]?mail": ["EMAIL_ADDRESS"],
    r"phone|tel|mobile|fax": ["PHONE_NUMBER"],
    r"(ip[-_]?addr|ip$|remote[-_]?ip|client[-_]?ip)": ["IP_ADDRESS"],
    r"(ssn|social[-_]?sec)": ["US_SSN"],
    r"(credit[-_]?card|card[-_]?num|cc[-_]?num)": ["CREDIT_CARD"],
    r"(name$|first[-_]?name|last[-_]?name|full[-_]?name|author|owner)": ["PERSON"],
    r"(address|street|city|zip|postal)": ["LOCATION"],
    r"(url|website|homepage|link)": ["URL"],
    r"(domain|host)": ["DOMAIN_NAME"],
}

# Boost applied when field name matches detected entity type
CONTEXT_BOOST: float = 0.15

# Suppression applied when field name suggests a DIFFERENT entity type
# than what was detected (reduces false positives)
CONTEXT_SUPPRESS: float = -0.1


def compute_context_boost(field_name: str, entity_type: str) -> float:
    """Compute confidence adjustment based on field-name/entity-type alignment.

    Returns:
        Positive float (boost) if field name matches entity type.
        Negative float (suppress) if field name expects a different entity type.
        Zero if field name has no known PII association.
    """
    field_lower = field_name.lower().rsplit(".", 1)[-1]  # Use leaf name only

    matched_types: list[str] = []
    for pattern, types in FIELD_CONTEXT_MAP.items():
        if re.search(pattern, field_lower):
            matched_types.extend(types)

    if not matched_types:
        # Field name has no known PII association — no adjustment
        return 0.0

    if entity_type in matched_types:
        # Field name matches detected entity — boost confidence
        return CONTEXT_BOOST

    # Field name expects a different entity type — suppress
    return CONTEXT_SUPPRESS
