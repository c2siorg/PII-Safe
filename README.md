# PII-Safe

PII-Safe is a privacy guard for agentic AI and MCP workflows. It detects PII in free text and structured JSON, applies policy-as-code decisions, and returns sanitized output with a risk score and auditable report.

## Problem Coverage

This implementation covers the requested baseline:

- Policy-based detection and configurable sanitization decisions (`allow`, `redact`, `pseudonymize`, `block`)
- Stable pseudonymization by incident scope (`EMAIL_01`, `IP_ADDRESS_01`, etc.)
- FastAPI middleware endpoints
- MCP-compatible tool bridge endpoints
- CLI for batch dataset sanitization
- Audit logging + privacy exposure scoring
- Secure token mapping for authorized re-identification
- Docker + Compose for local deployment with Redis
- Unit and integration tests

## Architecture

- API: `src/pii_safe/api/main.py`
- Core service: `src/pii_safe/core/service.py`
- Policy engine: `src/pii_safe/policies/engine.py`
- Default policy: `src/pii_safe/policies/default_policy.yaml`
- Detector stack: `src/pii_safe/detectors/`
	- Regex detector (default)
	- Optional Presidio adapter (`PII_SAFE_USE_PRESIDIO=1`)
- Persistence: `src/pii_safe/storage/sqlite_store.py`
- MCP bridge: `src/pii_safe/mcp/server.py`
- CLI: `src/pii_safe/cli.py`

## Quick Start

### 1. Install

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
pip install -e .
```

### 2. Interactive Demo (Easiest Way to Test!)

```bash
python examples/interactive_demo.py
```

**Then type in text with PII:**
```
📝 [analysis] Enter text or command: My email is alice@example.com, SSN: 123-45-6789

Transformations:
  • EMAIL → PSEUDONYMIZE at text
  • SSN → REDACT at text

┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Original                           ┃ Sanitized              ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━┩
│ My email is alice@example.com ...  │ My email is EMAIL_01 ... │
└────────────────────────────────────┴───────────────────────┘

Privacy Score: 0.34 (0=safe, 1=risky)
```

**Commands in interactive mode:**
- `analysis` / `storage` / `export` - Switch context
- `context` - Show policy differences
- `help` - Show all commands
- `quit` - Exit

### 3. Run API

```bash
export PYTHONPATH=src
python -m uvicorn src.pii_safe.api.main:app --reload --port 8000
```

### 4. Test sanitize endpoint

```bash
curl -X POST http://localhost:8000/sanitize \
	-H "Content-Type: application/json" \
	-d '{
		"content": {"email": "alice@example.com", "ip": "198.51.100.17"},
		"operation_context": "analysis",
		"incident_id": "inc-42"
	}'
```

### 5. Use MCP bridge

```bash
curl http://localhost:8000/mcp/capabilities

curl -X POST http://localhost:8000/mcp/tools/sanitize_pii \
	-H "Content-Type: application/json" \
	-d '{"content":"User bob@example.com from 203.0.113.9","operation":"analysis","incident_id":"inc-42"}'
```

### 6. Optional Integrations

**LangChain/Agent support:**
```bash
pip install -e ".[agents]"
python examples/langchain_runnable_demo.py
```

**Advanced NLP detection (Presidio):**
```bash
pip install presidio-analyzer presidio-anonymizer
export PII_SAFE_USE_PRESIDIO=1
python examples/interactive_demo.py
```

## Testing

**For maintainers & contributors**: See [TESTING.md](TESTING.md) for comprehensive testing guide.

**Quick validation** (5 minutes):

```bash
pip install -r requirements-dev.txt && pip install -e .
pytest -q
python -m uvicorn src.pii_safe.api.main:app &
curl -X POST http://localhost:8000/sanitize \
  -H "Content-Type: application/json" \
  -d '{"content":"Email: alice@example.com","operation_context":"analysis"}'
```

Covers:
- Unit & integration tests (8 tests)
- API endpoint validation
- CLI batch processing
- Policy context verification (analysis/export/storage)
- Docker deployment
- Optional Presidio integration
- LangChain runnable integration

## CLI Batch Sanitization

Sanitize JSONL dataset:

```bash
pii-safe sanitize \
	--input-path examples/data/security_logs.jsonl \
	--output-path examples/data/security_logs.sanitized.jsonl \
	--operation analysis \
	--incident-id incident-batch-1
```

## Re-identification (Authorized)

Only authorized callers should use this endpoint.

```bash
curl -X POST http://localhost:8000/reidentify \
	-H "Content-Type: application/json" \
	-H "X-API-Key: change-me" \
	-d '{"incident_id":"inc-42","token":"EMAIL_01"}'
```

## Policy-as-Code

Default policy file is at `src/pii_safe/policies/default_policy.yaml`.

Example behavior:

- `analysis`: PII mostly pseudonymized for contextual analytics
- `export`: high-risk values blocked/redacted
- `storage`: pseudonymized with stronger blocking defaults

Allowlist example included for `metadata.tenant_id`.

## Docker

```bash
docker compose up --build
```

API: `http://localhost:8000`

## Tests

```bash
pytest -q
```

## Notes for C2SI PR

- This implementation is intentionally modular so contributors can extend with:
	- Full Presidio pipeline tuning
	- LangChain/LangGraph adapters
	- Postgres backend
	- Streaming middleware and production authz model
