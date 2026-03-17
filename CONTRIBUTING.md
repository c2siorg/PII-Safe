# Contributing to PII-Safe

Thank you for your interest in contributing to PII-Safe! 🎉

## Getting Started

1. **Fork** the repository on GitHub
2. **Clone** your fork locally:
   ```bash
   git clone https://github.com/YOUR_USERNAME/PII-Safe.git
   cd PII-Safe
   ```
3. **Install** dependencies:
   ```bash
   pip install -r requirements.txt
   ```
4. **Create a branch** for your feature or fix:
   ```bash
   git checkout -b feature/your-feature-name
   ```

## Running Tests

```bash
pytest tests/ -v
```

## Project Structure

```
pii_safe/
├── core.py              # Main PIISafe class
├── detectors/
│   └── regex_detector.py  # Regex-based PII detection
└── redactors/
    └── redactor.py        # PII redaction and pseudonymization

tests/
└── test_pii_safe.py     # Test suite

examples/
└── basic_usage.py       # Usage examples
```

## Ways to Contribute

- Add new PII detection patterns (e.g. passport numbers, driver's license)
- Improve detection accuracy
- Add spaCy/Presidio-based NLP detection
- Add Flask middleware integration
- Add MCP server support
- Write more tests
- Improve documentation

## Submitting a PR

1. Make sure all tests pass: `pytest tests/ -v`
2. Add tests for any new functionality
3. Keep commits clean and descriptive
4. Open a Pull Request with a clear description of what you changed and why

## Need Help?

Join the C2SI Slack workspace or open a GitHub Discussion!
