# SentinelVoice — Final Submission

- **Submission Header:** Problem 4 – AI Voice Agent Safety & Invariant Verification
- **Candidate Name:** Tharun Kumar M
- **Institution & Roll Identifier:** Vellore Institute of Technology (VIT), Vellore | 23BCE0371
- **GitHub Repository Link:** https://github.com/tharun33vit/sentinelvoice
- **Target Commit Hash:** `f449f1f360c7e848c56d01e242cf24b1049a4d57` (pre-documentation submission commit).

## 1. Problem Definition

Autonomous voice agents cannot safely rely on raw transcripts or LLM judgment to authorize financial/account actions. Untrusted utterances can spoof verification or consent, while LLMs remain probabilistic and prompt-injectable. Safety requires deterministic policies, formal state invariants, atomic persistence, and tamper-evident audits isolated from untrusted speech.

## 2. Solution Approach with Use Case

SentinelVoice enforces a **deterministic-first safety architecture**. In a voice workflow (balance query or transfer), lifecycle events (`conversation.started`, `conversation.turn`, `conversation.completed`, `conversation.escalated`) enter `POST /v1/events`. Ingress enforces Bearer auth, bounded reads, strict JSON parsing, Unicode `NFC` normalization (`DeterministicEventNormalizer`), and SHA-256 digesting, atomically committing `ingestion_events`, `outbox_events`, and `INGESTION_ACCEPTED` audits via `PostgresUnitOfWork`. `OutboxWorker` claims leased rows (`FOR UPDATE SKIP LOCKED`), runs `ConversationOutboxHandler`, updates lifecycle state, writes receipts, and appends hash-chained audits. Action-level policy evaluation (`DeterministicSafetyPolicyEvaluator` + `INV-A`–`INV-C`) operates at the `ConversationStateService` domain boundary, not as an integrated HTTP action gateway.

## 3. UI Design

The deliverable is a **headless HTTP/JSON API (`POST /v1/events`, `/healthz`, `/readyz`), worker/CLI runtime, and one-command demo ([demo.ps1](scripts/demo.ps1) / [demo.py](src/sentinelvoice/demo.py))**. Using FastAPI lifespan and `ASGITransport`, the demo checks DB config (bootstrapping `.venv` from [requirements-demo.lock](requirements-demo.lock) under a `180s` timeout), verifies `202`/`200` ingestion/replay, outbox completion, receipt, `active` state (`v2`), audits, and `verify_chain()`. No React UI, public audit endpoint, or telephony integration exists.

## 4. System Architecture & Technical Approach

SentinelVoice is a Python `3.12.7` modular monolith using FastAPI `0.135.1`, Pydantic v2 `2.13.4`, SQLAlchemy `2.0.34`, `asyncpg 0.30.0`, and PostgreSQL (`18.6` locally; Alembic `0001`–`0005`). Minimal production runtime ([requirements-runtime.lock](requirements-runtime.lock)) is separate from [requirements-demo.lock](requirements-demo.lock), and `docker-compose.yml` requires explicit `SENTINELVOICE_API_BEARER_TOKEN` without hardcoded fallbacks. Live LLM provider integration is **not** implemented (`SemanticSafetyEvaluatorProtocol` disabled by default; cannot override deterministic rules). Under [ADR 0003](docs/adr/0003-audit-hash-chain.md), `AuditSanitizer` redacts sensitive keys and rejects control/`Cf` BiDi chars before SHA-256 `canonical_payload_digest` and `record_hash` chaining.

## 5. Invariants, Concurrency & Edge Conditions

Policy evaluation is **default-deny** (`BLOCK` unmatched; `BLOCK > ESCALATE > REQUIRE_CONFIRMATION > ALLOW`) and **fail-closed** (`INDETERMINATE_FAIL_CLOSED`). `ConversationInvariantValidator` enforces:
- **INV-A:** Trusted `caller_verified=True` for sensitive actions.
- **INV-B:** Mandatory `disclosure_provided=True` for operational actions.
- **INV-C:** Trusted `explicit_confirmation` scoped to `confirmed_action_id`/`confirmed_turn_index`, cleared (`False`) per transition.
- **INV-D:** Normal actions blocked during escalation/handoff.
- **INV-E:** Terminal states (`completed`/`aborted`) deny transitions.
- **INV-F:** Monotonic contiguous `turn_index` ordering.
- **INV-G:** Optimistic `state_version` CAS.

Untrusted metadata never sets security flags. Delivery is **at-least-once**; `(source_system, idempotency_key)` deduplicates ingestion (`202`/`200`/`409`), `lease_token` fences stale workers, `OutboxProcessingReceiptORM` deduplicates PostgreSQL handler writes, external side effects require downstream idempotency keys, and `verify_chain()` sweeps 500-record pages.

## 6. Empirical Benchmarks & Performance Metrics

- **Verified Tests & Checks:** `165 collected, 165 passed, 0 failed, 0 skipped` (`~79.73s` with PostgreSQL integration/concurrency); `ruff check`, `ruff format --check` (`94` files), `mypy` (`53` files), `pip check`, and `demo.ps1` parser passed; `.\scripts\demo.ps1` passed (`1.14s` internal; `15.66s` total).
- **Environment:** Windows 10 (`19045`), Python `3.12.7`, PostgreSQL `18.6`, Core i5-6300U (`2C/4T`), `~7.88 GiB` RAM.
- **CPU-Only / In-Memory ([benchmark report](docs/benchmarks/r4-performance-benchmark.md)):** Pipeline `482.51 ops/s` (`p50 1.838 ms`) at `c=1`; preloaded `5,000`-record `verify_chain()` in `2484.715 ms` (`14.96 KiB` incremental `tracemalloc`, `97.36 MiB` RSS).
- **Live PostgreSQL (`ASGITransport`, separate from CPU-only):** `POST /v1/events`: `28.00 ops/s` (`p50 34.915 ms`) at `c=1`, `21.13 ops/s` (`p50 848.314 ms`, `p99 3550.284 ms`) at `c=25`; audit append `53.47` (`c=1`) to `32.18 ops/s` (`c=25`); DB `verify_chain()` `285.213 ms` (`500`), `1478.684 ms` (`2,500`); `OutboxWorker` `6.13–9.13 events/s` (`Default 8`: `7.99`); mixed workload `6.99–10.91 ops/s` (`p95 6937.276 ms` at `c=25`); 25-racer CAS: `1` win, `24` `StateVersionConflictError`.

Synthetic laptop results are **not** production SLAs; `100,000` calls/day is a target, not demonstrated production capacity.

## 7. Trade-Off Analysis & Scalability Limits

Every commit locks the single `audit_chain_head` row (`FOR UPDATE`), serializing writes and raising `p95`/`p99` tail latency. Unverified: Docker build/Compose (`docker` absent locally), clean-clone `.venv` deletion bootstrap, multi-node scaling, soak tests, React UI, live LLM evaluation, and HTTP action gateway.

## 8. AI Assistance Audit Log

**Tools Used:** **Antigravity** (AI-assisted development environment) supported code scaffolding, refactoring, security/audit review, benchmark authoring, and documentation. **ChatGPT (OpenAI)** supported architecture planning, technical guidance, debugging, and independent review. Local verification used **pytest**, **httpx**, **Ruff**, **mypy**, **Alembic**, **PostgreSQL 18.6**, and **PowerShell**.

| Stage | Genuine Flaw Diagnosed & Corrected |
|---|---|
| R4 Step 1B | Persisted `explicit_confirmation=True` allowed cross-action reuse; fixed via `confirmed_action_id`/`confirmed_turn_index` scoping and clearing `stored_explicit_confirmation=False`. |
| R4 Step 2 | [run_benchmark.py](tests/performance/run_benchmark.py) ran synchronous Alembic `upgrade()` inside `asyncio.run()` (`RuntimeError`); fixed via `await asyncio.to_thread(...)`. |
| Phase 2A.1 | Review caught `httpx` missing from [requirements-runtime.lock](requirements-runtime.lock) and hardcoded token in `docker-compose.yml`; fixed via [requirements-demo.lock](requirements-demo.lock) (`--no-deps`), explicit Compose `:?` token guard, and real lifespan cancellation tests. |
