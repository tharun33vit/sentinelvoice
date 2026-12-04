# ADR 0001: Modular Monolith Architecture & Scaling Strategy

- **Status:** Accepted (Phase 0)
- **Date:** 2026-12-04
- **Context:** SentinelVoice must continuously audit autonomous AI voice agents against safety policies and invariants, targeting a simulated workload of 100,000 daily calls while guaranteeing idempotency, durability, and deterministic evaluation.

---

## Decision

We will build SentinelVoice initially as a **modular monolith** in Python 3.12 (FastAPI + SQLAlchemy 2 AsyncIO + PostgreSQL 16) with 11 strictly separated logical modules under `src/sentinelvoice/` communicating via typed contracts and `Protocol` interfaces.

## Alternatives Considered

1. **Microservices from Day 1 (API + Kafka + separate Policy/Invariant/Audit services):**
   - *Rejected for Phase 0/1:* Introduces distributed transaction complexity (harder idempotency and write-ahead audit guarantees), network serialization overhead, and multi-service local orchestration overhead without providing value at 100k calls/day (~1.16 calls/sec avg).
2. **Simple monolithic script / MVC without module boundaries:**
   - *Rejected:* Tends to couple HTTP handlers directly to ORM models and LLM calls, making deterministic testing, invariant isolation, and future service extraction brittle.

## Rationale & Consequences

- **Why appropriate initially:** 100,000 calls/day equals ~1.16 calls/sec average (~12–25 calls/sec at 10x–20x peak burst). A single async Python service with `asyncpg` pooling can evaluate deterministic rules in-memory and commit transactional audits to PostgreSQL 16 cleanly.
- **Atomic guarantees:** Event ingestion, idempotency key enforcement (`UNIQUE (source_system, idempotency_key)`), and audit persistence stay within ACID PostgreSQL transactions.
- **10x Scaling Path (1,000,000 calls/day):** Because modules interact via async `Protocol` interfaces:
  - `processing` workers can be extracted to standalone worker containers polling a partitioned PostgreSQL `SKIP LOCKED` queue or Kafka.
  - `semantic_evaluator` can be isolated in its own rate-limited worker pool.
  - `persistence` can introduce time-partitioned audit tables, PgBouncer, and read replicas.
- **Intentionally Postponed:**
  - External message broker (Kafka/RabbitMQ).
  - Distributed tracing backend (OpenTelemetry collector) beyond correlation IDs & structured logs.
  - Multi-region active-active replication.
  - React + TypeScript frontend UI (planned for a later phase).
