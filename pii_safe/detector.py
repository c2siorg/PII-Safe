import re
import spacy
import phonenumbers

nlp = spacy.load("en_core_web_sm")

class PIIDetector:
    def __init__(self, language="en"):
        self.language = language

    def detect_emails(self, text):
        pattern = r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'
        matches = re.finditer(pattern, text)
        return [{"type": "EMAIL", "value": m.group(), "start": m.start(), "end": m.end()} for m in matches]

    def detect_phones(self, text):
        results = []
        for match in phonenumbers.PhoneNumberMatcher(text, self.language.upper()):
            results.append({
                "type": "PHONE",
                "value": match.raw_string,
                "start": match.start,
                "end": match.end
            })
        return results

    def detect_entities(self, text):
        doc = nlp(text)
        results = []
        for ent in doc.ents:
            if ent.label_ in ["PERSON", "ORG", "GPE", "LOC"]:
                results.append({
                    "type": ent.label_,
                    "value": ent.text,
                    "start": ent.start_char,
                    "end": ent.end_char
                })
        return results

    def detect(self, text):
        results = []
        results.extend(self.detect_emails(text))
        results.extend(self.detect_phones(text))
        results.extend(self.detect_entities(text))
        return results