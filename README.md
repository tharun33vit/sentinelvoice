# SentinelVoice

**Deterministic-first AI Voice Agent Safety & Invariant Verification Platform**  
*Yubi Engineering Campus Challenge — Problem 4*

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
- **Database & Migrations:** `PostgreSQL 16` (`postgres:16.6-alpine` in Compose; verified locally on PostgreSQL `18.6`), `SQLAlchemy 2.0.34`, `asyncpg 0.30.0`, `Alembic 1.14.1`
- **Testing & Quality:** `pytest 8.4.2`, `pytest-asyncio 0.25.3`, `httpx 0.28.1`, `ruff 0.9.9`, `mypy 1.11.2`
- **Load Simulation:** `locust 2.32.10`

---

## Quickstart

### Prerequisites (Windows)

- Windows 10/11 with PowerShell and Python `3.12` (`py -3.12` preferred on PATH).
  - If `.\.venv\` is absent, `.\scripts\demo.ps1` automatically creates `.\.venv\` (marked with `.sentinelvoice-bootstrap-incomplete` until verified, allowing safe retry without overwriting or deleting pre-existing user environments) and installs strictly pinned dependencies from [`requirements-demo.lock`](requirements-demo.lock).
  - [`requirements-runtime.lock`](requirements-runtime.lock) remains separate and minimal for the production [`Dockerfile`](Dockerfile) runtime (adding only pinned `setuptools==84.2.1` for `--no-build-isolation`), without adding `httpx` or dev tools to the production image.
  - Note: A clean-clone `.venv` deletion bootstrap from scratch has **not** yet been independently executed.
- **PostgreSQL must be available and explicitly configured** for the local demo (SentinelVoice never silently invents a database URL and never runs `DROP`, `TRUNCATE`, or Alembic `downgrade` on user databases):
  - **Local PostgreSQL hostname vs. Docker Compose hostname:** Use `127.0.0.1:5432` (or `localhost:5432`) when connecting from the Windows host (`demo.ps1`, `pytest`), and `postgres:5432` only inside Docker Compose containers ([`docker-compose.yml`](docker-compose.yml)).
  - If copying [`.env.example`](.env.example) to `.env` for local Windows execution, change `postgres:5432` to `127.0.0.1:5432` and update credentials/database name, or export `$env:SENTINELVOICE_DATABASE_URL`:

```powershell
$env:SENTINELVOICE_DATABASE_URL = "postgresql+asyncpg://<user>:<password>@127.0.0.1:5432/<database>"
# Optional for demo.py (generates an ephemeral token in memory if unset); required explicitly for docker compose up api
```

### Reproducible One-Command Demo (180s Bounded Deadline)

Validates or bootstraps Python 3.12 `.venv` using [`requirements-demo.lock`](requirements-demo.lock), checks explicit database configuration (printing actionable local PostgreSQL / Docker setup diagnostics if unset), retries PostgreSQL `SELECT 1` readiness within the remaining budget, runs forward-only `alembic upgrade head`, executes real FastAPI lifespan + `ASGITransport` ingestion (`202`), idempotent replay (`200`, `deduplicated=true`), background `OutboxWorker` drain (`completed`), processing receipt persistence, conversation activation (`active`, `state_version=2`), audit persistence, and SHA-256 hash-chain verification under a bounded `180`-second global timeout (verified locally in **`1.14s` internal demo runtime / `15.66s` total script execution**; buffered subprocess output prints on step completion or timeout):

```powershell
.\scripts\demo.ps1
```

### Local Verification (Python 3.12 `.venv`)

```powershell
# Non-PostgreSQL unit, invariant, adversarial, startup, and harness tests (122 passed; 43 PG tests skip if URL unset)
.\.venv\Scripts\pytest.exe -v

# Full 165-test suite including 43 PostgreSQL integration and concurrency tests
$env:SENTINELVOICE_TEST_DATABASE_URL="postgresql+asyncpg://<user>:<password>@127.0.0.1:5432/<test_db>"
.\.venv\Scripts\pytest.exe -v

# Static analysis, formatting, type checking, dependency integrity, and PowerShell syntax check
.\.venv\Scripts\ruff.exe check .
.\.venv\Scripts\ruff.exe format --check .
.\.venv\Scripts\mypy.exe src
.\.venv\Scripts\pip.exe check
```

**Latest Verified Windows Results:**
- **Full PostgreSQL-enabled test suite (`pytest -v`):** `165 collected, 165 passed, 0 failed, 0 skipped` (`~79.73s`, including PostgreSQL integration and concurrency suites).
- **Static & dependency checks:** `ruff check .` passed, `ruff format --check .` passed (`94` files formatted), `mypy src` passed (`0` issues across `53` source files), `pip check` passed (`0` broken requirements), and PowerShell AST validation of [`scripts/demo.ps1`](scripts/demo.ps1) passed.
- **End-to-end demo (`.\scripts\demo.ps1`):** Passed (`1.14s` internal demo runtime; `15.66s` total script time).

### Docker Compose Stack (Unverified Locally)

Docker CLI/Engine is unavailable on the developer's Windows workstation, so Docker image builds ([`Dockerfile`](Dockerfile)) and Compose runs ([`docker-compose.yml`](docker-compose.yml), [`docker-compose.test.yml`](docker-compose.test.yml)) have **not** been verified. On a Docker-enabled host, `docker-compose.yml` has **no hardcoded fallback authentication token** and requires `SENTINELVOICE_API_BEARER_TOKEN` explicitly from the host environment:

```bash
export SENTINELVOICE_API_BEARER_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(24))')"

# Run pinned integration & concurrency tests
make test-pg

# Launch PostgreSQL 16 + Alembic migrations + SentinelVoice API
make run
```

### Verification Scope & Limitations

- Action-level `DeterministicSafetyPolicyEvaluator` and `INV-A`–`INV-C` run at the `ConversationStateService` domain service boundary rather than via a standalone HTTP action-evaluation endpoint (`POST /v1/events` drives conversation lifecycle transitions and `INV-D`–`INV-G`).
- Optional LLM semantic evaluation (`SemanticSafetyEvaluatorProtocol`, disabled by default), React dashboard UI, public/secured audit query endpoints, Docker build/Compose runtime, clean-clone `.venv` bootstrap from scratch, multi-node horizontal scaling, and the `100,000`-calls-per-day target have **not** been demonstrated in production or validated through a representative production-scale load test.

---

## Documentation Index

- [Architecture Specification](docs/architecture.md)
- [Requirements & Core Invariants](docs/requirements.md)
- [Threat Model & Security Controls](docs/threat-model.md)
- [Performance Benchmark Report (R4 Step 2)](docs/benchmarks/r4-performance-benchmark.md)
- [ADR 0001: Modular Monolith & Scaling](docs/adr/0001-architecture.md)
- [ADR 0002: Deterministic-First Safety Evaluation](docs/adr/0002-safety-evaluation.md)
- [ADR 0003: Tamper-Evident Audit Hash Chain](docs/adr/0003-audit-hash-chain.md)
- [Submission Notes](SUBMISSION.md)
