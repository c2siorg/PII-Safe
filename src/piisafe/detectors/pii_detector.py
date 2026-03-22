import re
import spacy
from typing import Optional

_nlp: Optional[spacy.language.Language] = None


def _get_nlp():
    global _nlp
    if _nlp is None:
        _nlp = spacy.load("en_core_web_sm")
    return _nlp


REGEX_PATTERNS = {
    "EMAIL": re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
    "PHONE": re.compile(r"(\+?\d{1,3}[\s\-]?)?(\(?\d{2,4}\)?[\s\-]?)?\d{3,4}[\s\-]?\d{4}"),
    "SSN": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "CREDIT_CARD": re.compile(r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b"),
    "IP_ADDRESS": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "AADHAAR": re.compile(r"\b\d{4}\s?\d{4}\s?\d{4}\b"),
    "PAN": re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"),
    "URL": re.compile(r"https?://[^\s]+"),
}

NER_TYPES = {"PERSON", "ORG", "GPE", "LOC"}

RISK_WEIGHTS = {
    "EMAIL": 0.9,
    "SSN": 1.0,
    "CREDIT_CARD": 1.0,
    "PHONE": 0.8,
    "AADHAAR": 1.0,
    "PAN": 0.9,
    "IP_ADDRESS": 0.6,
    "PERSON": 0.7,
    "ORG": 0.3,
    "GPE": 0.2,
    "LOC": 0.2,
    "URL": 0.3,
}


def detect(text: str) -> list[dict]:
    found = []
    for entity_type, pattern in REGEX_PATTERNS.items():
        for match in pattern.finditer(text):
            found.append({
                "text": match.group(),
                "entity_type": entity_type,
                "start": match.start(),
                "end": match.end(),
                "score": RISK_WEIGHTS.get(entity_type, 0.5),
            })
    nlp = _get_nlp()
    doc = nlp(text)
    for ent in doc.ents:
        if ent.label_ in NER_TYPES:
            found.append({
                "text": ent.text,
                "entity_type": ent.label_,
                "start": ent.start_char,
                "end": ent.end_char,
                "score": RISK_WEIGHTS.get(ent.label_, 0.5),
            })
    return _deduplicate(found)


def _deduplicate(entities: list[dict]) -> list[dict]:
    if not entities:
        return []
    entities.sort(key=lambda x: (x["start"], -x["score"]))
    result = []
    last_end = -1
    for ent in entities:
        if ent["start"] >= last_end:
            result.append(ent)
            last_end = ent["end"]
    return result


def privacy_score(entities: list[dict]) -> float:
    if not entities:
        return 0.0
    total = sum(e["score"] for e in entities)
    return round(min(total / 5.0, 1.0), 3)
