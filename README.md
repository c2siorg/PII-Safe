# PII-Safe

**Privacy middleware for AI agent workflows** — automatically detects, redacts, or pseudonymizes personal data before it reaches an LLM or is stored in memory.

## Schema-Aware JSON Detection

For agentic AI workflows, most PII arrives as structured tool-call payloads, not free text. PII-Safe provides **schema-aware detection** that scans JSON fields individually with **field-name context boosting** — a field named `"email"` containing an email address gets higher confidence than an email found in a `"notes"` field.

### Quick Start

```bash
# Install
pip install -e ".[dev]"
python -m spacy download en_core_web_sm

# Run tests
make test
```

### Usage

```python
from piisafe.schema_detector import SchemaDetector

detector = SchemaDetector()

# Detect PII in structured JSON
result = detector.detect({
    "customer": {
        "name": "John Smith",
        "email": "john@example.com",
        "notes": "Regular client since 2020"
    },
    "ticket": {
        "subject": "Account issue",
        "body": "Please contact me at 555-123-4567"
    }
})

# Iterate results
for field in result.fields_with_pii:
    print(f"{field.path}:")
    for entity in field.entities:
        print(f"  {entity.entity_type}: '{entity.text}' "
              f"(confidence: {entity.adjusted_confidence:.2f})")
```

Output:
```
customer.name:
  PERSON: 'John Smith' (confidence: 1.00)
customer.email:
  EMAIL_ADDRESS: 'john@example.com' (confidence: 1.00)
ticket.body:
  PHONE_NUMBER: '555-123-4567' (confidence: 0.75)
```

### How Context Boosting Works

| Field Name | Detected Entity | Boost | Effect |
|---|---|---|---|
| `email` | EMAIL_ADDRESS | +0.15 | Confidence increased — field name confirms detection |
| `email` | PERSON | -0.10 | Confidence reduced — field expects email, not person |
| `notes` | EMAIL_ADDRESS | 0.00 | No adjustment — generic field name |

The `FIELD_CONTEXT_MAP` in `field_context.py` is configurable — add patterns for domain-specific field names.

### Features

- **Recursive JSON traversal** — handles nested objects and arrays with path tracking
- **Field-name context boosting** — configurable patterns that adjust confidence based on field semantics
- **Presidio-powered detection** — 20+ entity types via Microsoft Presidio + spaCy NER
- **Overlap resolution** — conflicting entity detections resolved by confidence
- **Pydantic models** — validated, serializable results with `EntityDetection`, `FieldDetection`, `SchemaDetectionResult`

### Project Structure

```
src/piisafe/
├── schema_detector.py    # SchemaDetector: recursive JSON scanning
├── models.py             # Pydantic data models
└── field_context.py      # Field-name context map and boosting logic

tests/
└── test_schema_detector.py  # 11 tests
```

## License

Apache-2.0
