# SentinelVoice Architecture Specification (Phase 0)

> **Status:** Phase 0 Architectural Foundation & Module Contracts  
> **Target Workload:** 100,000 autonomous voice calls per day (design target; no measured benchmarks yet in Phase 0)  
> **Runtime Stack:** Python 3.12.7, FastAPI, Pydantic v2, SQLAlchemy 2 (AsyncIO), PostgreSQL 16

---

## 1. Architectural Style: Modular Monolith with Explicit Extraction Seams

SentinelVoice is designed as a **modular monolith** deployed as a stateless FastAPI application backed by PostgreSQL 16. Each of the 11 logical modules lives in its own subpackage under `src/sentinelvoice/` and communicates strictly through typed Pydantic/dataclass domain contracts and Python `Protocol` interfaces—never by reaching into another module's internal database tables or mutable state.

### Why a Modular Monolith Initially?
1. **Transactional integrity for safety invariants:** Event ingestion, idempotency key registration, and durable audit persistence can participate in atomic PostgreSQL transactions without distributed two-phase commit or saga complexity.
2. **Zero inter-service network serialization tax at baseline:** Calling deterministic rule evaluators and invariant verifiers in-process takes microseconds rather than RPC hops.
3. **Operational simplicity & reproducibility:** Single deployable container (`api`) + `postgres` enables one-command local verification (`make run`) and deterministic CI testing.
4. **Clear horizontal scaling path:** Because module boundaries use async `Protocol` interfaces and stateless processing, CPU-heavy or IO-bound components can be split into standalone worker processes or services at 10x scale without rewriting domain logic.

---

## 2. Logical Modules & Responsibilities

| # | Logical Module | Package | Responsibility |
|---|---|---|---|
| 1 | **API Gateway** | `sentinelvoice.api` | HTTP routing, request size/header guards, health/readiness probes (`/healthz`, `/readyz`), error mapping, auth middleware hook (Phase 1+). |
| 2 | **Event Ingestion** | `sentinelvoice.ingestion` | Validates ingestion envelopes, computes/enforces `(tenant_id, idempotency_key)` deduplication, durably records accepted events before async dispatch. |
| 3 | **Event Normalization** | `sentinelvoice.normalization` | Canonicalizes speaker roles, timestamps, Unicode (NFC), control-character stripping, and transcript turn ordering into immutable `NormalizedConversationEvent`. |
| 4 | **Asynchronous Processing** | `sentinelvoice.processing` | Bounded AsyncIO worker pool / task dispatcher, backpressure (`QUEUE_MAX_SIZE`), retry with exponential backoff, dead-letter state transitions. |
| 5 | **Deterministic Policy Engine** | `sentinelvoice.policy_engine` | Pure, side-effect-free, versioned rule evaluation (disclosure mandates, forbidden promises, PII/PCI leakage patterns, escalation triggers). Reproducible under fixed `policy_version`. |
| 6 | **Semantic Safety Evaluator** | `sentinelvoice.semantic_evaluator` | Explicitly fallible, timeout-bounded optional LLM evaluator for nuanced/contextual violations (coercion, implied guarantees, subtle toxicity). Never authoritative alone. |
| 7 | **Invariant Verification Engine** | `sentinelvoice.invariant_engine` | Formal state-machine & conversation-level invariant checks (e.g., consent before sensitive action, identity verification before account disclosure, no post-opt-out persuasion). |
| 8 | **Risk Classification Engine** | `sentinelvoice.risk_engine` | Aggregates deterministic policy findings, invariant violations, and (if available) semantic signals into a deterministic `RiskVerdict` (`PASS`, `WARN`, `FAIL`, `INDETERMINATE_FAIL_CLOSED`). |
| 9 | **Audit and Evidence Management** | `sentinelvoice.audit` | Builds immutable, evidence-backed `AuditRecord` payloads linking every violation to exact turn indices, rule IDs, policy version, and evaluation timestamps. |
| 10 | **Persistence Layer** | `sentinelvoice.persistence` | SQLAlchemy 2 async engine/session management, ORM models, repository implementations, uniqueness constraints, and append-only audit storage. |
| 11 | **Observability and Metrics** | `sentinelvoice.observability` | Structured JSON logging (with PII/secret redaction), correlation/trace IDs, Prometheus-compatible counters/histograms (Phase 1+). |

---

## 3. End-to-End Evaluation Flow (Target Design)

```text
Client / Voice Platform
        │  POST /v1/events (Idempotency-Key, bounded payload)
        ▼
┌───────────────────┐
│  1. API Gateway   │ ── Rejects oversized/malformed JSON (413/422)
└─────────┬─────────┘
          ▼
┌───────────────────┐     ┌──────────────────────────────────────┐
│ 2. Event Ingestion│────▶│ 10. Persistence: ingestion_events    │
│   (Idempotency)   │     │ UNIQUE(source_system, idempotency_key)│
└─────────┬─────────┘     └──────────────────────────────────────┘
          │ 202 Accepted (durably persisted)
          ▼
┌───────────────────┐
│ 4. Async Processor│ ── Bounded queue + retry/dead-letter
└─────────┬─────────┘
          ▼
┌───────────────────┐
│ 3. Normalization  │ ── Unicode NFC, control char scrub, turn sort
└─────────┬─────────┘
          │
          ├──────────────────────────┬──────────────────────────┐
          ▼                          ▼                          ▼
┌───────────────────┐    ┌──────────────────────┐   ┌───────────────────────┐
│ 5. Deterministic  │    │ 7. Invariant Engine  │   │ 6. Semantic Evaluator │
│   Policy Engine   │    │  (State transitions) │   │ (Optional / Fallible) │
└─────────┬─────────┘    └──────────┬───────────┘   └──────────┬────────────┘
          │                         │                          │ (timeout/error
          └─────────────────────────┴──────────────────────────┘  isolated)
                                    ▼
                        ┌───────────────────────┐
                        │ 8. Risk Classification│ ── Fail-closed on critical error
                        └───────────┬───────────┘
                                    ▼
                        ┌───────────────────────┐
                        │ 9. Audit & Evidence   │──▶ PostgreSQL 16 (append-only)
                        └───────────────────────┘
```

---

## 4. Core Architectural Decisions

### 4.1 Deterministic Safety Policy Engine (Stage 5) & LLM Independence
- **Declarative Policy Domain (`sentinelvoice.policy_engine.models`):**
  - Typed, frozen Pydantic v2 models define `AgentAction`, `ActionCategory`, `PolicyDefinition`, `PolicyCondition`, `PolicyEvaluationContext`, `PolicyDecision`, `DecisionEvidence`, `PolicyExplanation`, and `PolicyVersion`.
  - Policies use a finite set of allowlisted dotted field paths and declarative `ConditionOperator` predicates—zero `eval`, `exec`, or arbitrary Python expressions.
  - Default policies distinguish `PolicyOrigin.CORE_REQUIREMENT` (verification gates, credential/PCI prohibition, mandatory disclosure, human escalation, explicit confirmation) from `PolicyOrigin.ILLUSTRATIVE_DEMO` (amount threshold, informational query allowance).
- **Versioned Immutable Registry (`PolicyRegistry`):**
  - Rejects duplicate `policy_id`s and invalid `PolicyVersion` strings, orders active policies deterministically, exposes immutable tuples, and computes a canonical SHA-256 `policy_set_digest`.
- **Evaluation Flow, Precedence & Default Behavior (`DeterministicSafetyPolicyEvaluator`):**
  - Implements `DeterministicSafetyPolicyEvaluatorProtocol` as a pure, side-effect-free boundary decoupled from HTTP, PostgreSQL, and worker wiring.
  - **Outcomes:** `BLOCK`, `ESCALATE`, `REQUIRE_CONFIRMATION` (strictly `allowed=False`), and `ALLOW` (`allowed=True` only).
  - **Precedence:** Restrictiveness rank always takes precedence over numeric priority (`BLOCK > ESCALATE > REQUIRE_CONFIRMATION > ALLOW`), followed by highest `priority` and lowest `policy_id`. No `ALLOW` rule can override a matching restrictive rule.
  - **Default & Fail-Closed Behavior:** Unmatched actions default to `BLOCK` (`DEFAULT_DENY`); missing/invalid inputs, `policy_version` mismatches, empty registries, and unexpected evaluation exceptions fail closed to `BLOCK` (never silently returning `ALLOW`).
  - **Explainability & Known Limitations:** Every `PolicyDecision` includes a read-only `PolicyExplanation` (applicable/matched IDs, rule outcomes, sanitized evidence, version, digest, evaluation status, reason) without echoing raw transcripts or secrets. Current policies are loaded from a local deterministic registry; persistent policy storage and semantic/LLM evaluation remain deferred to later Phase 2 stages.
- **LLM Independence:** The optional LLM-based Semantic Safety Evaluator remains isolated behind `SemanticSafetyEvaluatorProtocol` and is never required for deterministic policy enforcement.

### 4.2 Event Idempotency Enforcement
- Every submitted event carries an explicit `(source_system, idempotency_key)` pair (plus payload SHA-256 hash).
- PostgreSQL enforces `UNIQUE (source_system, idempotency_key)`.
- Retried identical payloads return the original `event_id` and status without creating duplicate audit records.
- Reusing an `idempotency_key` with a **different** payload hash is rejected (`409 Conflict`) to prevent silent event tampering.

### 4.3 Durable Audit Persistence & Crash-Recovery Expectations
- **Write-ahead transactional outbox (Phase 1):** Every accepted `POST /v1/events` request persists both `ingestion_events` and `outbox_events` inside a single PostgreSQL ACID transaction (`INSERT ... ON CONFLICT DO NOTHING` on `(source_system, idempotency_key)` + `outbox_events` insert) **before** HTTP `202 Accepted` is returned.
- **Delivery Semantics (At-Least-Once, Not Exactly-Once):** The PostgreSQL outbox provides **at-least-once** dispatch semantics. True exactly-once distributed processing across worker crashes is intentionally **not** claimed: if a worker finishes an external side effect or evaluation and crashes immediately before `mark_completed` commits, another worker will reclaim the event once its lease expires. Instead, Phase 2 downstream audit persistence enforces idempotent effective-once storage via `UNIQUE (ingestion_event_id)` on `audit_records`.
- **Processing Leases, Fencing Tokens & Crash Recovery:**
  - `claim_pending_events` uses `SELECT ... FOR UPDATE SKIP LOCKED` to claim due rows (`status IN ('pending', 'retrying') AND next_attempt_at <= now_utc`) as well as stranded rows whose processing lease has expired (`status = 'processing' AND locked_until <= now_utc`).
  - Each claim assigns `locked_until = now_utc + SENTINELVOICE_OUTBOX_LEASE_SECONDS` and a fresh `lease_token` (`UUID`).
  - `mark_completed` and `mark_retry_or_dead_letter` lock the row (`FOR UPDATE`), require `status = 'processing'`, and verify `row.lease_token == lease_token`. Any stale worker whose lease was reclaimed fails with `OutboxLeaseLostError` (`InvalidOutboxTransitionError` for non-processing states), preventing stale-worker state corruption.
- **Retry & Dead-Letter State Machine:**
  - Transient failures call `mark_retry_or_dead_letter(max_attempts >= 1, next_attempt_at, error_code)`: `attempt_count` increments, `locked_until` and `lease_token` clear, and a sanitized `last_error_code` (max 64 safe chars, never raw credentials or exception text) is stored.
  - While `attempt_count < max_attempts`, the event moves to `retrying` and is ineligible until `next_attempt_at <= now_utc`.
  - Once `attempt_count >= max_attempts`, the event moves terminally to `dead_letter` (alongside `ingestion_events.status = 'dead_letter'`) and is never automatically reclaimed.
  - Completed (`completed`) and dead-letter (`dead_letter`) events are terminal and cannot be reclaimed.
- **Immutable audit trail (Phase 2):** Completed evaluations insert into `audit_records` and `violation_evidences` in a single atomic transaction alongside updating `ingestion_events.status = COMPLETED`.

### 4.4 Asynchronous Outbox Worker, Leases & Bounded Crash Recovery (Stage 4)
- **Worker Lifecycle (`OutboxWorker`):**
  - Polls `PostgresOutboxRepository.claim_batch(...)` using short transactions (`FOR UPDATE SKIP LOCKED`), strictly bounding batch claims to available semaphore slots (`min(outbox_batch_size, max_concurrency - active_tasks)`).
  - Database transactions are **never** held open while `OutboxEventHandlerProtocol.handle` executes.
  - Graceful `stop(timeout_seconds=...)` halts polling, awaits in-flight handlers up to the timeout, cancels remaining tasks, and resets concurrency gauges. Workers are not auto-started on FastAPI HTTP startup in Phase 1.
- **Heartbeat & Lease Ownership:**
  - Every claim assigns `locked_until = now_utc + outbox_lease_seconds` and a fresh `lease_token` (`UUID`).
  - While a handler runs, a background heartbeat calls `renew_lease(...)` every `outbox_heartbeat_interval_seconds` (`< outbox_lease_seconds`). If `renew_lease` raises `OutboxLeaseLostError` or `InvalidOutboxTransitionError`, the worker immediately cancels the running handler task.
  - Handlers are bounded by `outbox_handler_timeout_seconds`; timeouts cancel the handler and route to `HANDLER_TIMEOUT` retry.
- **Bounded Crash Recovery (`reclaim_count` vs `attempt_count`):**
  - `attempt_count`: counts **explicit, handled processing failures** recorded via `mark_retry_or_dead_letter`.
  - `reclaim_count`: counts **unexpected lease-expiration reclamations** (`status == 'processing' AND locked_until <= now_utc`) caused by worker crashes or heartbeat loss.
  - Once `reclaim_count > SENTINELVOICE_OUTBOX_MAX_LEASE_RECLAIMS`, `claim_batch` atomically quarantines the row to `dead_letter` (`last_error_code = 'LEASE_RECLAIM_LIMIT_EXCEEDED'`, `ingestion_events.status = 'dead_letter'`) so a poison payload cannot crash-loop indefinitely.
- **Retry & Dead-Letter Behavior:**
  - `RetryableHandlerError` (and unexpected exceptions, sanitized to `UNHANDLED_<TYPE>`) schedule exponential backoff (`retry_backoff_base_seconds * 2^attempt_count`) up to `max_retry_attempts`, then move to `dead_letter`.
  - `PermanentHandlerError` moves immediately to `dead_letter`.
- **Handler Idempotency Contract (`outbox_processing_receipts`):**
  - Because delivery is **at-least-once**, handlers MUST be idempotent. For PostgreSQL-backed durable side effects, `PostgresProcessingReceiptRepository.record_receipt_idempotent` enforces `UNIQUE(ingestion_event_id)` and `UNIQUE(outbox_event_id)` via `ON CONFLICT DO NOTHING`. Arbitrary external side effects without downstream idempotency keys cannot be guaranteed exactly-once.
- **Known Limitations:** `InMemoryMetricsRecorder` exposes process-local telemetry only (Prometheus `/metrics` export, audit record persistence `audit_records`, and semantic LLM integration remain deferred to subsequent stages).

### 4.5 Conversation State Machine, Safety Invariants & Optimistic Concurrency (Stage 6)
- **Authoritative Aggregate & Transition History (Migration `0004_conversation_state`):**
  - `conversations`: persists current `ConversationState`, monotonically increasing `state_version` (`>= 1`), `last_processed_turn_index` (`NULL` or `>= 0`), and security state flags (`caller_verified`, `disclosure_provided`, `explicit_confirmation`, `escalation_requested`).
  - `conversation_state_transitions`: append-only transition ledger enforcing `UNIQUE (conversation_id, state_version)`, `UNIQUE (triggering_event_id)`, and `FK (conversation_id) REFERENCES conversations(conversation_id) ON DELETE RESTRICT`.
- **Lifecycle State Machine (`sentinelvoice.invariant_engine.state_machine`):**
  - Six states: `CREATED`, `ACTIVE`, `ESCALATION_PENDING`, `HANDED_OFF`, `COMPLETED`, `ABORTED`.
  - Allowed transitions: `CREATED -> {ACTIVE, ESCALATION_PENDING, ABORTED}`; `ACTIVE -> {ACTIVE, ESCALATION_PENDING, COMPLETED, ABORTED}`; `ESCALATION_PENDING -> {HANDED_OFF, ABORTED}`; `HANDED_OFF -> {ACTIVE, COMPLETED, ABORTED}`; terminal states `COMPLETED` and `ABORTED` have empty outgoing sets.
  - `HANDED_OFF -> ACTIVE` is rejected (`UNAUTHORIZED_HANDOFF_RESUME`) unless `TrustedStateSignals` carries `signal_source = authorized_operator`, a non-blank `authorized_by`, and `authorized_resume_from_handoff = True`.
- **Safety Invariants A–G (`ConversationInvariantValidator`):**
  - `INV-A-SENSITIVE-VERIFICATION`: Sensitive actions (`financial_transaction`, `account_modification`, `pii_disclosure`) require `caller_verified = True`.
  - `INV-B-DISCLOSURE`: Operational queries/mutations/disclosures require `disclosure_provided = True`.
  - `INV-C-EXPLICIT-CONFIRMATION`: State-changing actions (`financial_transaction`, `account_modification`) require `explicit_confirmation = True`.
  - `INV-D-ESCALATION`: Normal agent actions are blocked in `ESCALATION_PENDING` / `HANDED_OFF` or when `escalation_requested = True`, and escalation-requested conversations cannot remain/resume in `ACTIVE` without authorized resume.
  - `INV-E-TERMINAL-STATE`: Transitions out of `COMPLETED` or `ABORTED` are always forbidden.
  - `INV-F-TURN-CONSISTENCY`: Turn indices must be strictly contiguous and monotonically increasing (`expected_next = 0` when `last_processed_turn_index is None`, else `last_processed_turn_index + 1`).
  - `INV-G-STATE-VERSION`: Caller `expected_state_version` must match persisted `ConversationAggregate.state_version`.
- **Trusted Signal Isolation & Policy Integration (`ConversationStateService`, `ConversationOutboxHandler`):**
  - Verification, disclosure, and confirmation flags can only be established via `TrustedStateSignals` (`trusted_platform_event` / `authorized_operator`) — never from raw transcript text, LLM outputs, or untrusted ingestion metadata (`ConversationOutboxHandler` ignores ingestion metadata for verification/consent).
  - Stage 5 `DeterministicSafetyPolicyEvaluator` is invoked using trusted projected flags; `ALLOW` can never override failed invariants, and `BLOCK` / `REQUIRE_CONFIRMATION` / mismatched `ESCALATE` block transition commit.
- **Optimistic Concurrency & At-Least-Once Idempotent Replay (`PostgresConversationRepository.apply_transition_cas`):**
  - Updates use `UPDATE conversations ... WHERE conversation_id = :id AND state_version = :expected_state_version` (`RETURNING ...`), inserting the `conversation_state_transitions` audit record in the same PostgreSQL transaction.
  - Stale CAS checks `conversation_state_transitions` for `triggering_event_id`; an already-applied event replays deterministically (`deduplicated = True`) without double state advancement, whereas a genuine concurrent race raises `StateVersionConflictError` (`RetryableHandlerError` in the outbox handler).
- **Explicit Design Assumptions & Known Limitations:**
  - `CONVERSATION_STARTED` handling in `ConversationOutboxHandler` synthesizes a deterministic `UUIDv5` bootstrap event ID to create `CREATED` idempotently before advancing to `ACTIVE`.
  - Contiguous turn sequencing rejects gaps (`OUT_OF_ORDER_TURN`) immediately rather than buffering out-of-order events in a staging table.
  - Event ingestion remains decoupled from automatic background worker startup.

### 4.6 Durable Audit Persistence & Tamper-Evident Hash Chain (Stage 7)
- **PostgreSQL Schema (Migration `0005_durable_audit_trail`):**
  - `audit_chain_head`: singleton row anchor (`chain_id = 'global'`, `head_sequence`, `head_hash`) initialized to `0` and `GENESIS_HASH` (`"0" * 64`).
  - `audit_records`: append-only ledger enforcing `UNIQUE (chain_sequence)`, `UNIQUE (idempotency_key)`, `UNIQUE (record_hash)`, `FK (ingestion_event_id)` / `FK (outbox_event_id)` (`ON DELETE RESTRICT`), `CHECK` constraints on the 13 `AuditEventCategory` values and 9 `AuditActorType` values, plus indexes on `(conversation_id, chain_sequence)`, `(correlation_id, chain_sequence)`, `(event_type, recorded_at)`, and `(event_id)`.
  - Conversation lifecycle transitions remain in `conversation_state_transitions` (`0004`) without duplicating aggregate state history.
- **Canonical Serialization & SHA-256 Chain (`sentinelvoice.audit.hash_chain`):**
  - `canonical_payload_digest`: SHA-256 over deterministic sorted compact JSON (`audit-content-v1`, RFC 8259 rejecting `NaN`/`Infinity`, UTC microsecond timestamps) excluding mutable/assigned sequence metadata (`chain_sequence`, `recorded_at`, `audit_id`, `previous_hash`, `record_hash`).
  - `record_hash`: SHA-256 over `audit-chain-v1` binding `audit_id`, `chain_sequence`, `recorded_at`, `canonical_payload_digest`, and `previous_hash` (`GENESIS_HASH = "0" * 64` for `chain_sequence == 1`).
- **Chain-Head Concurrency & Atomic Rollback (`PostgresAuditRepository`):**
  - No in-memory chain head exists; PostgreSQL `SELECT ... FOR UPDATE` on `audit_chain_head WHERE chain_id = 'global'` strictly serializes concurrent writers.
  - Inside one ACID transaction: pre-check `idempotency_key` -> acquire `'global'` lock -> re-check `idempotency_key` -> compute `chain_sequence = head_sequence + 1` and `record_hash` -> `INSERT audit_records` (`flush()`) -> `UPDATE audit_chain_head`. Any failure rolls back both tables cleanly.
- **Idempotency Model:**
  - Same `idempotency_key` + matching `canonical_payload_digest` returns the existing `DurableAuditRecord` (`deduplicated = True`) without advancing `head_sequence` or mutating `head_hash`.
  - Same `idempotency_key` + mismatched `canonical_payload_digest` raises `AuditConflictError`.
- **Data Minimization & Sanitization (`sentinelvoice.audit.sanitizer`):**
  - `sanitize_structured_evidence` recursively masks secrets, PII/PCI fields, and raw transcript keys (`transcript`, `text`, `turns`, `api_key`, `password`, `token`, `pan`, `ssn`, etc.) across nested dicts, lists, and tuples with `[REDACTED]`, rejects naive datetimes, non-finite floats, unsupported types, and excessive nesting (`> 12`), enforces UTF-8/NFC safety on `actor_reference` / `reason_code`, and bounds serialized evidence at `16,384` bytes (`DEFAULT_MAX_EVIDENCE_BYTES`).
- **Query & Verification Interface (`AuditTrailService`):**
  - Supports querying by `conversation_id`, `correlation_id`, and full or checkpointed `verify_chain(from_sequence=...)`, detecting modified fields (`PAYLOAD_DIGEST_MISMATCH`), forged hashes (`RECORD_HASH_MISMATCH`), missing records (`SEQUENCE_GAP`), duplicates (`DUPLICATE_SEQUENCE`), and out-of-order entries (`SEQUENCE_OUT_OF_ORDER`) and returning sanitized `AuditChainVerificationReport` results without public DB exposure.
- **Security Boundaries & Performance Tradeoffs:**
  - *Privileged DBA limitation:* A privileged database administrator with write access to both `audit_records` and `audit_chain_head` could rewrite the entire chain from genesis or a compromised point. Future mitigation uses periodic external WORM/KMS-signed checkpoint anchoring (see [ADR 0003](adr/0003-audit-hash-chain.md)).
  - *Throughput tradeoff:* Single global lock provides strict total order across all events for SentinelVoice's 100k/day envelope; 10x+ horizontal scaling requires per-partition/tenant sub-chains or asynchronous Merkle tree batching.

### 4.7 Scaling to 100,000 Daily Calls (Design Envelope)
- **Workload math (analytical target, not measured):**
  - 100,000 calls/day ≈ 1.16 calls/sec average.
  - Assuming an average call has 10–20 turns (if evaluated at call-end as 1 transcript payload, that is ~1.16 events/sec average; with a 10x–20x peak-hour burst factor, peak load is ~12–25 calls/sec).
  - If streaming turn-by-turn (say 20 events/call), average is ~23 events/sec and 10x peak is ~230 events/sec.
- A single stateless FastAPI + Uvicorn worker process with asyncpg connection pooling (`pool_size=20`) and in-process deterministic evaluation is architected to absorb this envelope once Phase 1 persistence and workers are implemented and benchmarked via Locust.

### 4.8 Components Needing Horizontal Scaling at 10x Workload (1,000,000 calls/day)
At 10x scale (~120–250 calls/sec peak or ~2,300 turn-events/sec peak):
1. **Asynchronous Processing Workers:** Extract from in-process `asyncio.Queue` to horizontally scaled stateless worker pods backed by a durable broker or partitioned PostgreSQL `SKIP LOCKED` queue / Kafka / Redis Streams.
2. **Semantic Safety Evaluator:** Offload to an isolated rate-limited worker pool with dedicated GPU/API concurrency quotas so LLM tail latency never stalls deterministic evaluation.
3. **Persistence Layer:** Partition `audit_records` (e.g., per-day/per-tenant sub-chains or Merkle batching to relieve global `audit_chain_head` contention) and `ingestion_events` by time, add read replicas for audit query/dashboard reads, and introduce PgBouncer connection pooling.
4. **API Gateway:** Run multiple stateless FastAPI replicas behind a load balancer.

### 4.9 Architectural Security Controls & Intentionally Deferred Items
- **External message broker (Kafka / RabbitMQ):** Deferred until single-node AsyncIO + PostgreSQL outbox benchmarks demonstrate a concrete bottleneck.
- **Authentication, Ingress Trust Boundary & Exposure Policy:**
  - `POST /v1/events` enforces service-to-service Bearer credential verification (`SENTINELVOICE_API_AUTH_ENABLED`, default `True`; `SENTINELVOICE_API_BEARER_TOKEN`, compared in constant time via `hmac.compare_digest`) prior to reading request bodies or emitting validation diagnostics. Missing or invalid credentials return `401 Unauthorized` with `WWW-Authenticate: Bearer`.
  - In `production` and `staging` environments, `Settings` and `runtime.py` fail closed at startup if `api_auth_enabled` is `False` or `api_bearer_token` has fewer than 16 characters; local `development`/`test` may explicitly opt out (`SENTINELVOICE_API_AUTH_ENABLED=False`) without affecting production enforcement.
  - `/healthz` and `/readyz` remain intentionally unauthenticated minimal liveness/readiness probes (no DSNs, credentials, or tenant data; `/readyz` reflects both PostgreSQL connectivity and background `OutboxWorker` health when enabled). Transport TLS termination, per-tenant mTLS/JWT federation, and perimeter rate limiting are assumed to sit at the upstream gateway / ingress proxy.
- **Concrete SQLAlchemy Alembic migrations & table DDL:** Implemented across Alembic revisions `0001`–`0005`.
- **React + TypeScript Audit Dashboard:** Scheduled for a dedicated later frontend phase.
- **Live LLM provider SDK integration:** Deferred until deterministic policy + invariant engines are verified; Semantic Safety Evaluator starts behind an abstract `Protocol` with a deterministic/stubbed disabled implementation.
