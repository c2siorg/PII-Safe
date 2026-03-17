# PII-Safe

Production AI agents process a lot of sensitive data. Customer 
emails, security logs, incident reports, chat transcripts — all 
of it ends up in LLM context windows, often without any 
sanitization layer in between.

PII-Safe sits between your data and your model. It detects 
personal information, applies your privacy policy, and returns 
sanitized output — before anything reaches the LLM.

## What it does

Incoming data (prompts, tool payloads, documents, memory writes) 
passes through a detection and policy engine. Depending on your 
configuration, detected PII is allowed, redacted, pseudonymized, 
or blocked. Every decision is logged with a full audit trail.

The same email address that gets pseudonymized during internal 
analysis gets fully redacted on export. Rules live in YAML, not 
in your application code.

## Detection

- Regex patterns for structured PII (emails, IPs, phone numbers)
- spaCy NER for names, organizations, locations
- HuggingFace transformer fallback for context-dependent cases
- phonenumbers library for international phone number validation

## Policy engine

Policies are defined in YAML and evaluated per operation context.
Real-time middleware prioritizes speed. Batch analysis can use 
higher-recall transformer detection. You decide.

## Tech stack

- Python, FastAPI
- spaCy, HuggingFace, phonenumbers
- PostgreSQL / SQLite, Redis
- Docker
- LangChain, LangGraph, MCP

## Status

Under active development as part of Google Summer of Code 2026 
with C2SI. Contributions and discussion welcome in the issues.
