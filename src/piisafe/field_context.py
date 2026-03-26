"""Field-name context map for confidence boosting / suppression.

When a field name like ``email`` contains PII of type ``EMAIL_ADDRESS``, we
boost confidence because the field semantics *confirm* the detection.  When the
field is ``email`` but the detected entity is ``PERSON`` (e.g. the name
portion of an address), we *suppress* confidence because the match is likely
incidental.
"""

from __future__ import annotations

import re

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

CONTEXT_BOOST: float = 0.15
"""Added to confidence when field name semantically matches the entity type."""

CONTEXT_SUPPRESS: float = -0.1
"""Added to confidence when field name contradicts the entity type."""

# ---------------------------------------------------------------------------
# Field-name -> expected entity type mapping
# ---------------------------------------------------------------------------
# Keys are compiled regexes (case-insensitive) that match common field names.
# Values are the PII entity types those fields are *expected* to contain.

FIELD_CONTEXT_MAP: dict[re.Pattern[str], str] = {
    re.compile(r"e[-_]?mail", re.IGNORECASE): "EMAIL_ADDRESS",
    re.compile(r"phone|tel(ephone)?|mobile|cell", re.IGNORECASE): "PHONE_NUMBER",
    re.compile(r"(full[-_]?)?name|first[-_]?name|last[-_]?name|sur[-_]?name", re.IGNORECASE): "PERSON",
    re.compile(r"addr(ess)?|street|city|zip|postal", re.IGNORECASE): "LOCATION",
    re.compile(r"ssn|social[-_]?sec", re.IGNORECASE): "US_SSN",
    re.compile(r"ip[-_]?addr(ess)?", re.IGNORECASE): "IP_ADDRESS",
    re.compile(r"credit[-_]?card|cc[-_]?num", re.IGNORECASE): "CREDIT_CARD",
    re.compile(r"date[-_]?of[-_]?birth|dob|birth[-_]?date", re.IGNORECASE): "DATE_OF_BIRTH",
    re.compile(r"passport", re.IGNORECASE): "PASSPORT",
}


def compute_context_boost(field_name: str, entity_type: str) -> float:
    """Return a confidence adjustment based on field-name / entity-type alignment.

    Returns
    -------
    float
        * ``CONTEXT_BOOST``    (+0.15) when the field name matches the entity type.
        * ``CONTEXT_SUPPRESS`` (-0.10) when the field name matches a *different* type.
        * ``0.0``              when the field name is not in the context map.
    """
    for pattern, expected_type in FIELD_CONTEXT_MAP.items():
        if pattern.search(field_name):
            if entity_type == expected_type:
                return CONTEXT_BOOST
            return CONTEXT_SUPPRESS
    return 0.0
