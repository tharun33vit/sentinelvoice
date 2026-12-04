# SentinelVoice

**Deterministic-first AI Voice Agent Safety & Invariant Verification Platform**  
*Yubi Engineering Campus Challenge — Problem 4*

> **Current Stage:** Phase 2, Stage 6 (Hardened Ingestion, Async Outbox Worker with Leases & Receipts, Deterministic Safety Policy Engine, and Conversation State-Machine Invariants `INV-A`–`INV-G` with PostgreSQL Optimistic Concurrency; Alembic Migrations `0001`–`0004`).
>
> Persistent audit-record assembly (`audit_records`), LLM semantic evaluation, and 100k/day Locust simulation remain scheduled for subsequent stages.

---

## Core Design Principles

1. **Deterministic-First Safety Core:** Policy rules and conversation state-machine invariants run deterministically under a pinned `policy_version`, independent of any LLM.
2. **Fallible Semantic Isolation:** LLM-based semantic evaluation is isolated behind an optional, timeout-bounded interface (`SemanticSafetyEvaluatorProtocol`) and can never override or suppress deterministic violations.
3. **Atomic Write-Ahead Ingestion & At-Least-Once Outbox:** `POST /v1/events` persists `ingestion_events` and `outbox_events` in one PostgreSQL ACID transaction with `(source_system, idempotency_key)` uniqueness enforcement before returning `202 Accepted`. Downstream outbox dispatch provides **at-least-once** delivery using `FOR UPDATE SKIP LOCKED`, `locked_until` leases, `lease_token` fencing, and `dead_letter` handling.
4. **Evidence-Preserving NFC Normalization:** Transcript text uses Unicode NFC normalization (never NFKC, preserving financial digits/symbols), rejects NUL/surrogates and `NaN`/`Infinity` JSON constants, and strips invisible BiDi/C0 control characters while retaining `original_text`.
5. **Synthetic Data Only:** No real customer conversation data or PII is stored or used.

---

## Target Technology Stack

- **Python:** `3.12.7`
- **API Framework:** `FastAPI 0.135.1`, `Uvicorn 0.41.0`, `Pydantic 2.13.4` (`pydantic-settings 2.15.0`)
- **Database & Migrations:** `PostgreSQL 16` (`postgres:16.6-alpine` in Docker; compatible with PostgreSQL 18), `SQLAlchemy 2.0.34`, `asyncpg 0.30.0`, `Alembic 1.14.1`
- **Testing & Quality:** `pytest 8.4.2`, `pytest-asyncio 0.25.3`, `httpx 0.28.1`, `ruff 0.9.9`, `mypy 1.11.2`
- **Load Simulation:** `locust 2.32.10`

---

## Quickstart

### Local Verification (Python 3.12 `.venv`)

```powershell
# Unit, invariant, adversarial, and app-startup tests (no PostgreSQL required)
.\.venv\Scripts\pytest.exe -v

# Full suite including PostgreSQL integration and concurrency tests
$env:SENTINELVOICE_TEST_DATABASE_URL="postgresql+asyncpg://<user>:<password>@127.0.0.1:5432/<test_db>"
.\.venv\Scripts\pytest.exe -v

# Static analysis & formatting
.\.venv\Scripts\ruff.exe check src tests alembic
.\.venv\Scripts\ruff.exe format --check src tests alembic
.\.venv\Scripts\mypy.exe src
```

### Real PostgreSQL Integration & Full Stack (Docker Host)

```bash
# Run migrations + real PostgreSQL integration and concurrency tests
make test-pg

# Launch PostgreSQL 16 + Alembic migrations + SentinelVoice API
make run
```

---

## Documentation Index

- [Architecture Specification](docs/architecture.md)
- [Requirements & Core Invariants](docs/requirements.md)
- [Threat Model & Security Controls](docs/threat-model.md)
- [ADR 0001: Modular Monolith & Scaling](docs/adr/0001-architecture.md)
- [ADR 0002: Deterministic-First Safety Evaluation](docs/adr/0002-safety-evaluation.md)
- [Submission Notes](SUBMISSION.md)
