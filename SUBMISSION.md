# SentinelVoice — Submission Overview (Phase 1)

- **Challenge:** Yubi Engineering Campus Challenge — Problem 4 (AI Voice Agent Safety & Invariant Verification)
- **Project:** SentinelVoice
- **Milestone:** Phase 1 Complete (Hardened Event Ingestion, Normalization & Lease-Fenced PostgreSQL Outbox)

---

## Implemented Architecture & Guarantees

1. **Modular Monolith Foundation:** 11 decoupled modules under `src/sentinelvoice/` communicating via immutable Pydantic v2 domain models and `Protocol` interfaces, with strict startup `Settings` validation and recursive sensitive-field log redaction (`redact_sensitive_fields` across mappings, lists, and tuples).
2. **Hardened Ingestion API (`POST /v1/events`):**
   - Requires `X-Idempotency-Key` (`400` if missing/blank).
   - Enforces `max_payload_bytes` via both early `Content-Length` checks and streaming chunk accounting (`_read_bounded_body`) that aborts chunked payloads immediately (`413`) without buffering unbounded bodies in RAM.
   - Rejects malformed JSON and non-RFC-8259 constants (`NaN`, `Infinity`, `-Infinity` via `parse_constant` and `allow_nan=False`) with `400 MALFORMED_JSON`.
3. **Evidence-Preserving Normalization & Digesting:** `DeterministicEventNormalizer` enforces UTF-8/surrogate/NUL checks, strips invisible BiDi/C0 control characters while retaining `original_text`, applies Unicode `NFC` (never `NFKC`, preserving financial amounts/symbols), normalizes timestamps to UTC, rejects duplicate `turn_index`, and computes canonical SHA-256 digests.
4. **Atomic Idempotency & PostgreSQL Migrations:** [migration 0001](alembic/versions/0001_initial_ingestion_and_outbox.py) and [migration 0002](alembic/versions/0002_outbox_lease_and_constraints.py) manage `ingestion_events` and `outbox_events` with `JSONB`, `CHECK` constraints, and `UNIQUE(source_system, idempotency_key)`. `PostgresIngestionRepository` uses atomic `INSERT ... ON CONFLICT DO NOTHING RETURNING ...` plus digest comparison (`202` accepted, `200` identical replay, `409` conflict).
5. **At-Least-Once Outbox with Leases & Crash Recovery:** `PostgresOutboxRepository` claims due `pending`/`retrying` rows and expired `processing` leases (`locked_until <= now_utc`) via `FOR UPDATE SKIP LOCKED`, issuing a per-claim UUID `lease_token`. `mark_completed` and `mark_retry_or_dead_letter` require `status == 'processing'` and matching `lease_token` (`OutboxLeaseLostError` for stale workers), persist sanitized `last_error_code`, and quarantine exhausted events to `dead_letter`. Exactly-once processing is **not** claimed; Phase 2 audit persistence will enforce `UNIQUE(ingestion_event_id)` for effective-once audit creation.

---

## Verification Scope & PostgreSQL Requirement

- **Test Suite:** 53 tests across `unit`, `invariant`, `adversarial`, `integration`, and `concurrency` suites. The 12 database-backed integration and concurrency tests require an accessible PostgreSQL instance (`SENTINELVOICE_TEST_DATABASE_URL`) or Docker (`make test-pg`); without that variable set, those 12 tests skip cleanly while all 41 non-DB tests execute (`0` warnings after replacing `TestClient` with `httpx.AsyncClient` + `ASGITransport` and real FastAPI lifespan).
- **Static Quality Gates:** `ruff check`, `ruff format --check`, and strict `mypy` pass across all source, test, and migration files.
- **Deferred to Phase 2:** Outbox worker dispatcher loop, deterministic policy ruleset, conversation state-machine invariant execution, audit record tables/persistence, and 100k/day Locust simulation.

---

## AI Assistance Audit Log

| Date | Stage | Flaw Diagnosed & Fixed |
|---|---|---|
| 2026-12-04 | Phase 0 | **Flaw:** Initial `requirements.lock` from Windows `pip freeze` included Windows-only `pywin32` and local editable paths that fail Linux Docker builds. **Diagnosis & Fix:** Separated Linux-compatible transitive runtime pins into `requirements-runtime.lock` and pointed `Dockerfile` to it. |
| 2026-12-04 | Phase 1 | **Flaw:** Async pytest fixtures called synchronous Alembic `command.upgrade`/`downgrade` while `alembic/env.py` ran `asyncio.run(...)`, raising `RuntimeError: asyncio.run() cannot be called from a running event loop`. **Diagnosis & Fix:** Added `config.attributes.get("connection")` support in `alembic/env.py` and executed test fixture migrations via `await asyncio.to_thread(...)` with explicit engine disposal. |
| 2026-12-04 | Stage 2 | **Flaw:** Passing `"ck_outbox_events_..."` into `op.create_check_constraint` / `op.drop_constraint` caused SQLAlchemy's `MetaData` naming convention (`ck_%(table_name)s_%(constraint_name)s`) to double-prefix names (`ck_outbox_events_ck_outbox_events_...`). **Diagnosis & Fix:** Caught via `alembic upgrade/downgrade --sql` inspection before running against DB; stripped the redundant `ck_<table>_` prefix in migration `0002` so DDL constraint names match ORM metadata identically. |
