from .detectors.regex_detector import RegexDetector
from .redactors.redactor import Redactor


class PIISafe:
    """
    PIISafe — middleware that detects and redacts PII before it reaches an LLM.

    Usage:
        safe = PIISafe()
        clean_text = safe.process("My email is john@example.com")
        # => "My email is [EMAIL]"
    """

    def __init__(self, mode: str = "redact"):
        """
        Args:
            mode: 'redact' replaces PII with labels, 'pseudonymize' replaces with fake data
        """
        self.mode = mode
        self.detector = RegexDetector()
        self.redactor = Redactor(mode=mode)

    def process(self, text: str) -> str:
        """Detect and redact PII from input text."""
        entities = self.detector.detect(text)
        return self.redactor.redact(text, entities)

    def scan(self, text: str) -> list:
        """Return a list of detected PII entities without redacting."""
        return self.detector.detect(text)
