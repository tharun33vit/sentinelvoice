# SentinelVoice — Final Submission

- **Submission Header:** Problem 4 – AI Voice Agent Safety & Invariant Verification
- **Candidate Name:** Tharun Kumar M
- **Institution & Roll Identifier:** Vellore Institute of Technology (VIT), Vellore | 23BCE0371
- **GitHub Repository Link:** https://github.com/tharun33vit/sentinelvoice
- **Target Commit Hash:** To be supplied separately to the campus coordinator.
- **Status:** Phase 2 Stage 7 + R4 Hardening & PostgreSQL Benchmarking + Phase 11 Demo Complete

## 1. Problem Definition

Voice agents executing financial/account actions cannot safely rely on raw transcripts or LLM judgment for authorization. Untrusted utterances can spoof confirmation or verification intent, while LLMs remain probabilistic and prompt-injectable. Safety enforcement must isolate untrusted transcripts from deterministic policies, state invariants, atomic persistence, and tamper-evident audit logging.

## 2. Solution Approach with Use Case

SentinelVoice uses a **deterministic-first safety architecture**. In a voice workflow (balance query or transfer), synthetic events (`conversation.started`, `conversation.turn`, `conversation.completed`, `conversation.escalated`) enter `POST /v1/events`. Ingress enforces Bearer auth, bounded streaming reads, strict JSON validation, Unicode `NFC` normalization (`DeterministicEventNormalizer`), and SHA-256 canonical digesting, atomically committing `ingestion_events`, `outbox_events`, and `INGESTION_ACCEPTED` audits in one `PostgresUnitOfWork` transaction. Background `OutboxWorker` tasks claim leased rows, run deterministic policies and `INV-A`–`INV-G` (`ConversationStateService`), apply CAS transitions, persist receipts, and append hash-chained audits.

## 3. UI Design

The deliverable is a **headless HTTP/JSON API (`POST /v1/events`, `/healthz`, `/readyz`), worker/CLI platform, and one-command demo ([demo.ps1](scripts/demo.ps1) / [demo.py](src/sentinelvoice/demo.py))**. Using FastAPI lifespan and `ASGITransport`, the demo verifies authenticated ingestion (`202`), replay (`200`), background `OutboxWorker` completion, receipts, active state, audits, and `verify_chain()`. No frontend UI, public audit endpoint, or telephony interface exists.

## 4. System Architecture & Technical Approach

SentinelVoice is a modular monolith using Python `3.12.7`, FastAPI `0.135.1`, Pydantic v2 `2.13.4`, SQLAlchemy `2.0.34` AsyncIO, `asyncpg 0.30.0`, PostgreSQL (`18.6` locally; Alembic `0001`–`0005`), and immutable domain `Protocol` contracts. `SemanticSafetyEvaluatorProtocol` is only an advisory timeout-bounded interface (`llm_evaluator_enabled=false` default) that cannot override deterministic policies or invariants. Under [ADR 0003](docs/adr/0003-audit-hash-chain.md), `AuditSanitizer` applies key/schema minimization and rejects control/`Cf` BiDi characters before SHA-256 `canonical_payload_digest` and `record_hash` chaining.

## 5. Invariants, Concurrency & Edge Conditions

Policy evaluation is **default-deny** (`BLOCK` unmatched, precedence `BLOCK > ESCALATE > REQUIRE_CONFIRMATION > ALLOW`) and **fail-closed** (`INDETERMINATE_FAIL_CLOSED`, blocking writes if `AuditTrailService` or `UnitOfWork` is missing). `ConversationInvariantValidator` enforces:
- **INV-A:** Trusted `caller_verified=True` for sensitive actions.
- **INV-B:** Mandatory `disclosure_provided=True` for operational actions.
- **INV-C:** Trusted `explicit_confirmation` scoped to `confirmed_action_id` or `confirmed_turn_index` for state-changing actions, never persisted across turns.
- **INV-D:** Normal agent actions blocked during escalation/handoff.
- **INV-E:** Terminal states (`completed`/`aborted`) deny transitions.
- **INV-F:** Monotonic contiguous `turn_index` ordering.
- **INV-G:** Optimistic `state_version` compare-and-swap (CAS).

Untrusted metadata never sets security flags. Delivery is **at-least-once** (not exactly-once): `(source_system, idempotency_key)` deduplicates ingestion (`202`/`200`/`409`), `FOR UPDATE SKIP LOCKED` + `lease_token` fencing guards outbox claims, `OutboxProcessingReceiptORM` deduplicates handler side effects, and `verify_chain()` verifies hash links in 500-record pages.

## 6. Empirical Benchmarks & Performance Metrics

- **Verified Tests (PostgreSQL enabled):** `161 passed, 0 failed, 0 skipped` (`69.70s`); `.\scripts\demo.ps1` passed (`exit code 0`, `13.11s`).
- **Environment:** Windows 10 Pro build `19045`, Python `3.12.7`, PostgreSQL `18.6` (`sentinelvoice_test`), Intel Core i5-6300U (`2` cores / `4` logical CPUs), `~7.88 GiB` RAM.
- **CPU-Only / In-Memory ([benchmark report](docs/benchmarks/r4-performance-benchmark.md)):** Pipeline `482.51 ops/s` (`p50 1.838 ms`) at `c=1`; paginated `verify_chain()` across `5,000` preloaded records in `2484.715 ms` (`14.96 KiB` incremental `tracemalloc`, `97.36 MiB` RSS).
- **Live PostgreSQL (`ASGITransport`, distinct from CPU-only):** Isolated `POST /v1/events`: `28.00 ops/s` (`p50 34.915 ms`) at `c=1` and `21.13 ops/s` (`p50 848.314 ms`, `p99 3550.284 ms`) at `c=25`; audit append `53.47 ops/s` (`c=1`) to `32.18 ops/s` (`c=25`); DB `verify_chain()` `285.213 ms` (`500` records) and `1478.684 ms` (`2,500` records); `OutboxWorker` `6.13–9.13 events/s` (`Default 8`: `7.99`); mixed ingestion+worker `6.99–10.91 ops/s` (`p95 6937.276 ms` at `c=25`); 25-racer CAS probe: `1` win, `24` `StateVersionConflictError` rejections.

Results are synthetic single-laptop benchmarks, **not** production SLAs (`100,000` calls/day capacity is not production-verified).

## 7. Trade-Off Analysis & Scalability Limits

Every write transaction locks the single `audit_chain_head` row (`FOR UPDATE`), serializing commits across ingress and workers and elevating `p95`/`p99` tail latency under contention. Multi-node scaling, production soak testing, Docker verification (`docker` absent locally), headless Locust runs, public audit endpoints, and live LLM evaluation remain unverified or future work.

## 8. AI Assistance Audit Log

**Tools Used:** **Antigravity** (AI-assisted development environment) supported code scaffolding, refactoring, security/audit review, benchmark authoring, and documentation. **ChatGPT (OpenAI)** supported architecture planning, technical guidance, debugging, and independent review. Local verification used **pytest**, **httpx**, **Ruff**, **mypy**, **Alembic**, **PostgreSQL 18.6**, and **PowerShell**.

| Stage | Genuine Flaw Diagnosed & Fixed |
|---|---|
| Phase 0/Stage 2 | Windows `pip freeze` broke Linux Docker builds (`requirements-runtime.lock` split); Alembic double-prefixed `ck_<table>_` until caught via `--sql`. |
| R4 Step 1B | Persisted `explicit_confirmation=True` allowed reuse across later sensitive actions; fixed via `confirmed_action_id`/`confirmed_turn_index` scoping and atomic clear (`stored_explicit_confirmation = False`). |
| R4 Step 2 | [run_benchmark.py](tests/performance/run_benchmark.py) ran synchronous Alembic `upgrade()` inside an active `asyncio.run()` loop (`RuntimeError`); fixed via `await asyncio.to_thread(...)` and redacted diagnostics. |
