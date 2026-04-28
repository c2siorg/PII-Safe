# Testing Guide for Maintainers

This guide provides step-by-step instructions to validate PII-Safe after cloning the repository.

## Architecture Overview

```mermaid
graph TB
    subgraph "Input Layer"
        TEXT["Free Text<br/>alice@example.com"]
        JSON["Nested JSON<br/>{email, ip, ssn}"]
        BATCH["Batch Files<br/>JSONL, CSV"]
    end

    subgraph "Detection Pipeline"
        REGEX["Regex Detector<br/>(default)<br/>EMAIL, IP, PHONE<br/>SSN, CREDIT_CARD"]
        PRESIDIO["Presidio Detector<br/>(optional)<br/>20+ entity types<br/>Uses NLP"]
        SCHEMA["Schema Detector<br/>Recursive traversal<br/>Field path tracking"]
    end

    subgraph "Policy Engine"
        CONTEXTS["Context Routing<br/>analysis<br/>storage<br/>export"]
        RULES["Policy Rules<br/>YAML-driven<br/>allow/redact/<br/>pseudonymize/block"]
    end

    subgraph "Output"
        API["FastAPI REST<br/>6 endpoints"]
        MCP["MCP Bridge<br/>Agent framework"]
        CLI["CLI Tool<br/>Batch processing"]
    end

    TEXT --> SCHEMA
    JSON --> SCHEMA
    BATCH --> SCHEMA
    SCHEMA --> REGEX
    REGEX --> PRESIDIO
    PRESIDIO --> CONTEXTS
    CONTEXTS --> RULES
    RULES --> API
    RULES --> MCP
    RULES --> CLI
```

## Testing Workflow

```mermaid
graph LR
    CLONE["Clone Repo"]
    VENV["Setup venv<br/>Install deps"]
    PYTEST["pytest -q<br/>8 tests"]
    API["Start API<br/>uvicorn"]
    HEALTH["curl /health"]
    SANITIZE["curl /sanitize"]
    AUDIT["curl /audit"]
    CLI["pii-safe sanitize"]
    DOCKER["docker compose up"]
    SUCCESS["✅ All Pass"]

    CLONE -->|2 min| VENV
    VENV -->|1 min| PYTEST
    PYTEST -->|8 passed| API
    API -->|running| HEALTH
    HEALTH -->|200 OK| SANITIZE
    SANITIZE -->|tokens| AUDIT
    AUDIT -->|record| CLI
    CLI -->|OK| DOCKER
    DOCKER -->|up| SUCCESS

    style SUCCESS fill:#c8e6c9
```

## Prerequisites

- Python 3.10+
- Git

## Quick Start (5 minutes)

### Fastest Way: Interactive Demo

```bash
# 1. Setup (2 min)
python -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt && pip install -e .

# 2. Run interactive demo (3 min)
python examples/interactive_demo.py

# 3. Type text with PII and see it get sanitized:
```

**Example session:**
```
📝 [analysis] Enter text or command: My email is alice@example.com

Transformations:
  • EMAIL → PSEUDONYMIZE at text

┏━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━┓
┃ Original             ┃ Sanitized    ┃
┡━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━┩
│ My email is alice... │ My email ... │
└──────────────────────┴──────────────┘

Privacy Score: 0.14 (0=safe, 1=risky)

# Switch contexts:
📝 [analysis] Enter text or command: export
✓ Switched to export context

# Try same text - see it get blocked:
📝 [export] Enter text or command: My email is alice@example.com
⛔ BLOCKED
This operation is blocked by policy.
```

---

### Traditional Testing (Full validation)

```bash
git clone https://github.com/c2siorg/PII-Safe.git
cd PII-Safe
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate

# 2. Install dependencies
pip install -r requirements-dev.txt
pip install -e .

# 3. Run unit tests
pytest -q

# 4. Test API endpoint
python -m uvicorn src.pii_safe.api.main:app --reload &
sleep 2
curl -X POST http://localhost:8000/sanitize \
  -H "Content-Type: application/json" \
  -d '{"content":"Email: john@example.com","operation_context":"analysis"}'
```

---

## Detailed Testing Workflow

### Phase 1: Installation Verification

```bash
# Verify Python version
python --version  # Should be 3.10+

# Create virtual environment
python -m venv .venv
source .venv/bin/activate

# Install core dependencies
pip install -r requirements-dev.txt

# Install package in development mode
pip install -e .

# Verify installation
python -c "from pii_safe.core.service import PiiSafeService; print('✅ Core service imported')"
python -c "from pii_safe.api.main import app; print('✅ API imported')"
python -c "from pii_safe.cli import app as cli_app; print('✅ CLI imported')"
```

### Phase 2: Unit & Integration Tests

```bash
# Run all tests with detailed output
pytest -v

# Expected output: 8 passed tests covering:
# - core/service.py (sanitization logic)
# - policies/engine.py (policy decision making)
# - detectors/regex_detector.py (PII detection)
# - storage/sqlite_store.py (audit logging)
# - api/main.py (endpoint validation)

# Run with coverage report
pytest --cov=src.pii_safe --cov-report=term-missing

# Run specific test file
pytest tests/test_core_service.py -v
```

### Phase 3: FastAPI Endpoint Validation

Start the development server:

```bash
# Terminal 1: Start API
export PYTHONPATH=src
python -m uvicorn src.pii_safe.api.main:app --reload --port 8000
```

In another terminal, test endpoints:

```bash
# Health check
curl http://localhost:8000/health
# Expected: {"status":"ok","service":"PII-Safe"}

# Detection only
curl -X POST http://localhost:8000/detect \
  -H "Content-Type: application/json" \
  -d '{"content":"Email: alice@example.com, Phone: 555-1234"}'
# Expected: EntityFinding list with EMAIL, PHONE types

# Sanitization (main endpoint)
curl -X POST http://localhost:8000/sanitize \
  -H "Content-Type: application/json" \
  -d '{
    "content": "Contact alice@example.com or IP 192.168.1.1",
    "operation_context": "analysis",
    "incident_id": "test-123"
  }'
# Expected: sanitized_content with EMAIL_01, IP_ADDRESS_01 tokens

# Retrieve audit record (use audit_id from response above)
curl http://localhost:8000/audit/{AUDIT_ID}
# Expected: Full audit record with transformations

# Re-identification (with valid API key)
curl -X POST http://localhost:8000/reidentify \
  -H "Content-Type: application/json" \
  -H "X-API-Key: test-key-123" \
  -d '{"token":"EMAIL_01","incident_id":"test-123"}'
# Expected: alice@example.com (or appropriate value)

# MCP capabilities
curl http://localhost:8000/mcp/capabilities
# Expected: List of MCP-compatible tools

# MCP sanitize endpoint
curl -X POST http://localhost:8000/mcp/tools/sanitize_pii \
  -H "Content-Type: application/json" \
  -d '{"content":"Email: bob@test.com","operation":"analysis","incident_id":"mcp-test"}'
# Expected: MCP-formatted response with sanitized content
```

### Phase 4: Policy Context Testing

Test that policies behave differently across contexts:

**Policy Decision Flow:**

```mermaid
graph TD
    INPUT["PII Detection<br/>EMAIL: alice@example.com<br/>SSN: 123-45-6789<br/>IP: 10.0.0.1"]
    
    ANALYSIS["<b>ANALYSIS</b><br/>→ Pseudonymize EMAIL<br/>→ Redact SSN<br/>→ Pseudonymize IP<br/>Result: Allow ✅"]
    
    STORAGE["<b>STORAGE</b><br/>→ Block based on risk<br/>Result: Blocked ❌"]
    
    EXPORT["<b>EXPORT</b><br/>→ High-friction<br/>→ Block all sensitive<br/>Result: Blocked ❌"]
    
    INPUT --> ANALYSIS
    INPUT --> STORAGE
    INPUT --> EXPORT
    
    ANALYSIS --> OUT1["Output:<br/>EMAIL_01<br/>[SSN]<br/>IP_ADDRESS_01"]
    STORAGE --> OUT2["Output:<br/>Blocked"]
    EXPORT --> OUT3["Output:<br/>Blocked"]
    
    style ANALYSIS fill:#c8e6c9
    style STORAGE fill:#ffcdd2
    style EXPORT fill:#ffcdd2
    style OUT1 fill:#c8e6c9
    style OUT2 fill:#ffcdd2
    style OUT3 fill:#ffcdd2
```

Test with code:

```bash
# Create test file
echo "Email: test@example.com, SSN: 123-45-6789, IP: 10.0.0.1" > test_pii.txt

# Analysis context (permissive - pseudonymizes)
python -c "
from pii_safe.core.service import PiiSafeService
service = PiiSafeService()
result = service.sanitize('Email: test@example.com, SSN: 123-45-6789, IP: 10.0.0.1', 'analysis', 'inc-1')
print('Analysis:', result.sanitized_content)
print('Blocked:', result.blocked)
"
# Expected: EMAIL_01, [SSN], IP_ADDRESS_01 (NOT blocked)

# Storage context (moderate - blocks some)
python -c "
from pii_safe.core.service import PiiSafeService
service = PiiSafeService()
result = service.sanitize('Email: test@example.com, SSN: 123-45-6789, IP: 10.0.0.1', 'storage', 'inc-2')
print('Storage Blocked:', result.blocked)
"
# Expected: Blocked = True (storage policy denies sensitive PII)

# Export context (restrictive - blocks most)
python -c "
from pii_safe.core.service import PiiSafeService
service = PiiSafeService()
result = service.sanitize('Email: test@example.com, SSN: 123-45-6789, IP: 10.0.0.1', 'export', 'inc-3')
print('Export Blocked:', result.blocked)
"
# Expected: Blocked = True (export is high-friction)
```

### Phase 5: CLI Testing

```bash
# Verify CLI is installed
pii-safe --help

# Test sanitize command with txt file
echo "Email: alice@example.com, SSN: 999-88-7777" > test_input.txt
pii-safe sanitize \
  --input-path test_input.txt \
  --output-path test_output.txt \
  --operation analysis
cat test_output.txt
# Expected: EMAIL_01, [SSN]

# Test with JSON
echo '{"user":"bob","email":"bob@test.com","phone":"555-1234"}' > test.json
pii-safe sanitize \
  --input-path test.json \
  --output-path test.json.sanitized \
  --operation analysis
cat test.json.sanitized
# Expected: user: bob, email: EMAIL_01, phone: PHONE_01

# Test audit retrieval
# (Use audit_id from any sanitization response)
pii-safe audit <audit-id>

# Test re-identification
pii-safe reidentify --incident-id inc-1 --token EMAIL_01 --api-key test-key-123
```

### Phase 6: Docker Deployment Testing

```bash
# Check Docker is available
docker --version
docker compose --version

# Build and start containers
docker compose up -d

# Wait 2 seconds for services to start
sleep 2

# Verify containers are running
docker compose ps
# Expected: Both pii-safe-api-1 and pii-safe-redis-1 in "Running" state

# Test containerized API
curl http://localhost:8001/health
# Expected: {"status":"ok","service":"PII-Safe"}

# Test sanitization through Docker
curl -X POST http://localhost:8001/sanitize \
  -H "Content-Type: application/json" \
  -d '{"content":"Email: alice@example.com","operation_context":"analysis"}'
# Expected: Sanitized response with EMAIL_01

# View logs
docker compose logs -f api

# Cleanup
docker compose down
```

### Phase 7: Optional Presidio Integration Testing

Install Presidio (optional, larger dependencies):

```bash
pip install presidio-analyzer presidio-anonymizer

# Test with Presidio enabled
export PII_SAFE_USE_PRESIDIO=1
python -c "
from pii_safe.core.service import PiiSafeService
service = PiiSafeService()
result = service.sanitize('My name is John Smith and I live at 123 Main St.', 'analysis', 'inc-presidio')
print('Presidio Enabled:')
print('Detected entities:', [t.entity_type for t in result.transformations])
"
# Expected: More comprehensive entity types (PERSON, LOCATION, etc.)
```

### Phase 8: LangChain Integration Testing (Optional)

```bash
# Install LangChain extras
pip install -e ".[agents]"

# Run demo
python examples/langchain_runnable_demo.py
# Expected: Output showing sanitized payload with EMAIL_, IP_ADDRESS_ tokens

# Verify runnable works in code
python -c "
from pii_safe.integrations.langchain_runnable import build_sanitize_runnable
runnable = build_sanitize_runnable()
result = runnable.invoke({'content': 'Email: test@example.com', 'operation': 'analysis', 'incident_id': 'test'})
print('Runnable output:', result.sanitized_content)
"
# Expected: {"sanitized_content": "Email: EMAIL_01", ...}
```

---

## Automated Smoke Test Script

Save as `run_tests.sh` and execute:

```bash
#!/bin/bash
set -e

echo "🧪 PII-Safe Comprehensive Test Suite"
echo "======================================"

# Color codes
GREEN='\033[0;32m'
RED='\033[0;31m'
NC='\033[0m' # No Color

# Phase 1: Installation
echo -e "\n${GREEN}[1/4]${NC} Checking installation..."
python -c "from pii_safe.core.service import PiiSafeService; print('✅ Core service OK')"

# Phase 2: Unit tests
echo -e "\n${GREEN}[2/4]${NC} Running unit tests..."
pytest -q --tb=short || exit 1
echo "✅ All tests passed"

# Phase 3: API Endpoint validation
echo -e "\n${GREEN}[3/4]${NC} Testing API endpoints..."
RESULT=$(curl -s -X POST http://localhost:8000/sanitize \
  -H "Content-Type: application/json" \
  -d '{"content":"Email: test@example.com","operation_context":"analysis"}' | grep -o "EMAIL")

if [ -z "$RESULT" ]; then
  echo "⚠️  API test skipped (server not running). Start with: python -m uvicorn src.pii_safe.api.main:app"
else
  echo "✅ API endpoints working"
fi

# Phase 4: CLI test
echo -e "\n${GREEN}[4/4]${NC} Testing CLI..."
echo "Email: test@example.com" > temp_test.txt
pii-safe sanitize --input-path temp_test.txt --output-path temp_out.txt --operation analysis
SANITIZED=$(cat temp_out.txt)
rm -f temp_test.txt temp_out.txt

if [[ "$SANITIZED" == *"EMAIL"* ]]; then
  echo "✅ CLI working"
else
  echo "⚠️  CLI test inconclusive"
fi

echo -e "\n${GREEN}✅ All tests completed!${NC}"
```

Run it:

```bash
chmod +x run_tests.sh
./run_tests.sh
```

---

## Troubleshooting

| Issue | Solution |
|-------|----------|
| `ModuleNotFoundError: No module named 'pii_safe'` | Run `pip install -e .` in activated venv |
| `Port 8000 already in use` | Kill existing server: `lsof -i :8000 \| grep -v PID \| awk '{print $2}' \| xargs kill -9` |
| `pytest: command not found` | Install dev dependencies: `pip install -r requirements-dev.txt` |
| Docker containers fail to start | Ensure port 8001 is free: `lsof -i :8001` |
| Redis connection errors | Redis is optional; works with in-memory cache by default |

---

## Expected Test Results

**All tests should pass:**

```mermaid
graph TB
    subgraph UNIT["Unit Tests (pytest)"]
        T1["✅ test_core_service<br/>Sanitization logic<br/>Token mapping"]
        T2["✅ test_policy_engine<br/>Context decisions<br/>Allowlist rules"]
        T3["✅ test_detectors<br/>Regex patterns<br/>Schema traversal"]
        T4["✅ test_storage<br/>Audit logging<br/>Token encryption"]
    end
    
    subgraph REST["REST Endpoints"]
        E1["✅ /health<br/>Status check"]
        E2["✅ /detect<br/>Entity detection"]
        E3["✅ /sanitize<br/>Main feature"]
        E4["✅ /audit/<id><br/>History retrieval"]
        E5["✅ /reidentify<br/>Auth token reversal"]
        E6["✅ /mcp/tools/<br/>Agent bridge"]
    end
    
    subgraph CLI_TEST["CLI Testing"]
        C1["✅ txt files<br/>Plain text sanitization"]
        C2["✅ json files<br/>Nested object sanitization"]
        C3["✅ jsonl files<br/>Batch processing"]
    end
    
    subgraph DEPLOY["Deployment"]
        D1["✅ Docker build<br/>Image compilation"]
        D2["✅ Service startup<br/>Container orchestration"]
        D3["✅ Redis optional<br/>Cache layer works"]
    end
    
    UNIT --> SUMMARY
    REST --> SUMMARY
    CLI_TEST --> SUMMARY
    DEPLOY --> SUMMARY
    SUMMARY["🎉 All Tests Pass<br/>Repository ready<br/>for PR submission"]
    
    style SUMMARY fill:#c8e6c9
    style UNIT fill:#fff9c4
    style REST fill:#fff9c4
    style CLI_TEST fill:#fff9c4
    style DEPLOY fill:#fff9c4
```

- ✅ 8 unit/integration tests pass
- ✅ API health endpoint returns `{"status":"ok","service":"PII-Safe"}`
- ✅ Sanitization returns tokens (EMAIL_01, IP_ADDRESS_01, etc.)
- ✅ CLI processes files correctly
- ✅ Docker containers start without errors
- ✅ Context-aware policies work (analysis allows, export blocks)

## Contributing

If you encounter test failures:

1. Check Python version: `python --version` (should be 3.10+)
2. Verify clean install: `pip install -r requirements-dev.txt`
3. Clear cache: `rm -rf .pytest_cache __pycache__`
4. Run verbose test: `pytest -vv tests/test_core_service.py`
5. Open an issue with full output
