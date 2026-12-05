# SentinelVoice Requirements & Engineering Invariants

> **Scope:** Phase 0 Specification  
> All Phase 1+ behaviors specified here include explicit verification criteria. Phase 0 implements only configuration validation, application startup scaffolding, and module contracts.

---

## 1. Functional Requirements

| ID | Requirement | Target Phase |
|---|---|---|
| FR-01 | Accept structured voice conversation transcript events via versioned HTTP API (`POST /v1/events`). | Phase 1 |
| FR-02 | Enforce strict Pydantic v2 schema validation, payload byte limits, and turn-count limits. | Phase 0 (config/contracts), Phase 1 (endpoints) |
| FR-03 | Normalize transcript encodings (Unicode NFC), scrub control characters, and sort turns deterministically. | Phase 1 |
| FR-04 | Evaluate normalized conversations against a versioned deterministic policy ruleset. | Phase 1 |
| FR-05 | Verify conversation state-machine invariants (e.g., consent, verification ordering, opt-out compliance). | Phase 1 |
| FR-06 | Optionally invoke an isolated, timeout-bounded Semantic Safety Evaluator without blocking deterministic verdicts. | Phase 2 |
| FR-07 | Classify overall risk deterministically and persist evidence-backed audit records in PostgreSQL 16. | Phase 1 |
| FR-08 | Expose health (`/healthz`), readiness (`/readyz`), and audit retrieval endpoints. | Phase 0 (`/healthz`), Phase 1 (`/readyz`, audits) |
| FR-09 | Provide synthetic workload simulation targeting 100,000 daily calls via Locust. | Phase 2 |

---

## 2. Non-Functional Requirements

- **Python Runtime:** `3.12.x` (verified locally on `3.12.7`).
- **Database:** `PostgreSQL 16` via `asyncpg` + `SQLAlchemy 2.0` async engine.
- **Reproducibility:** Exact pinned direct dependencies (`requirements.txt`, `requirements-dev.txt`), full lockfile (`requirements.lock`), and containerized startup (`make run`).
- **Zero Real PII:** All development, testing, and benchmarking must use strictly synthetic conversation datasets.
- **Target Capacity Envelope:** 100,000 daily calls (~1.16 calls/sec average; ~12–25 calls/sec peak assuming 10x–20x burst). *No throughput/latency numbers are claimed in Phase 0.*

---

## 3. Core Engineering Invariants

Every invariant below specifies **what it guarantees**, **how the architecture enforces it**, and **how it will be tested**. We explicitly distinguish between guarantees enforced in Phase 0 vs. Phase 1+.

### INV-01: Strict Input Validation
- **Guarantee:** No unvalidated, type-mismatched, oversized (`> SENTINELVOICE_MAX_PAYLOAD_BYTES`), or excessively deep/long (`> SENTINELVOICE_MAX_TRANSCRIPT_TURNS`) payload enters the processing pipeline.
- **Enforcement:** API Gateway enforces `Content-Length` / body byte cap prior to JSON parsing; Pydantic v2 models use `ConfigDict(extra="forbid", strict=False)` with explicit field length, enum, and timestamp constraints. Startup settings reject invalid environment bounds (`fail-fast` at boot).
- **Test Strategy:** Unit tests for config bounds (`tests/unit/test_config.py` in Phase 0); adversarial tests for extra fields, missing required fields, negative timestamps, and oversized payloads (`tests/adversarial/` in Phase 1).

### INV-02: Event-Level Idempotency
- **Guarantee:** Submitting the same `(source_system, idempotency_key)` with the same canonical payload hash never triggers duplicate evaluation side effects or duplicate audit records. Submitting the same key with a different payload hash is rejected (`409 Conflict`).
- **Enforcement:** PostgreSQL `UNIQUE (source_system, idempotency_key)` constraint on `ingestion_events` using atomic `INSERT ... ON CONFLICT DO NOTHING RETURNING ...` followed by payload hash comparison.
- **Test Strategy:** Integration and concurrency invariant tests firing N parallel identical and conflicting requests for the same idempotency key (`tests/invariant/` in Phase 1).

### INV-03: Durable Audit Persistence
- **Guarantee:** Once `POST /v1/events` returns `202 Accepted`, the event is durably committed to PostgreSQL WAL before the HTTP response is sent, and its final evaluation produces an append-only `AuditRecord`.
- **Enforcement:** Ingestion writes and commits the `ingestion_events` row synchronously before enqueuing to the async worker. Audit persistence commits `audit_records`, `violation_evidences`, and `ingestion_events.status` atomically in one transaction.
- **Test Strategy:** Integration test simulating worker crash after acceptance and verifying startup recovery sweeps and completes the persisted `PENDING` event (`tests/integration/` in Phase 1).

### INV-04: Deterministic Evaluation Under an Unchanged Policy Version
- **Guarantee:** Given identical `AgentAction` / `NormalizedConversationEvent` input and identical `PolicyRegistry` (`policy_set_version` + `policy_set_digest`), the Deterministic Safety Policy Engine produces bit-for-bit identical `PolicyDecision` and `PolicyExplanation` outputs, independent of any LLM.
- **Enforcement:** `PolicyRegistry` and `DeterministicSafetyPolicyEvaluator` are immutable, pure, side-effect-free, and free of dynamic code execution (`eval`/`exec`) or wall-clock calls, enforcing strict outcome precedence (`BLOCK > ESCALATE > REQUIRE_CONFIRMATION > ALLOW`) and default-deny (`BLOCK` when unmatched).
- **Test Strategy:** Repeated deterministic evaluation, precedence conflict, default-deny, immutability, and exception fail-closed tests (`tests/unit/test_policy_engine.py`, `tests/invariant/test_policy_invariants.py`).

### INV-05: Policy-Version Traceability
- **Guarantee:** Every `PolicyDecision` and future persisted `AuditRecord` permanently records the exact `policy_set_version` and canonical SHA-256 `policy_set_digest` under which it was evaluated; mismatched `PolicyEvaluationContext.policy_version` fails closed (`INVALID_INPUT_FAIL_CLOSED`).
- **Enforcement:** `PolicyRegistry` computes `policy_set_digest` over sorted serialized definitions, and `DeterministicSafetyPolicyEvaluator` rejects context version mismatches before rule matching.
- **Test Strategy:** Unit and invariant tests verifying digest stability across input permutations, digest sensitivity to rule changes, and version-mismatch fail-closed behavior (`tests/unit/test_policy_engine.py`, `tests/invariant/test_policy_invariants.py`).

### INV-06: Evidence-Backed Violation Records
- **Guarantee:** No violation or non-pass risk verdict may be emitted without structured evidence referencing exact `rule_id` / `invariant_id`, `turn_index` (or conversation span), matched criterion, and severity.
- **Enforcement:** Pydantic domain schema validation on `ViolationEvidence` and `AuditRecord` enforces non-empty evidence lists whenever `risk_verdict != PASS` (unless `INDETERMINATE_FAIL_CLOSED`, which must attach the failure reason/error code as evidence).
- **Test Strategy:** Invariant unit test asserting schema rejection of violation verdicts with empty evidence (`tests/invariant/` in Phase 1).

### INV-07: Fail-Closed Handling for Critical Evaluation Failures
- **Guarantee:** When a critical deterministic evaluator, invariant engine, or persistence step fails unexpectedly (with `SENTINELVOICE_FAIL_CLOSED_ON_CRITICAL_ERROR=true`), the system never marks the conversation `PASS`. It emits/records `INDETERMINATE_FAIL_CLOSED` and raises an alert metric/log.
- **Enforcement:** Explicit exception boundary in the processing orchestrator converts unhandled critical evaluation errors into `INDETERMINATE_FAIL_CLOSED` status (and dead-letter state if persistence of the failure record itself fails after retries).
- **Test Strategy:** Fault-injection test monkeypatching a critical policy rule to raise an exception and asserting the resulting verdict is `INDETERMINATE_FAIL_CLOSED`, never `PASS` (`tests/invariant/` in Phase 1).

### INV-08: Safe Concurrent Processing
- **Guarantee:** Concurrent evaluation of distinct or identical calls exhibits no cross-call state leakage, race conditions, or shared mutable state corruption.
- **Enforcement:** Stateless rule evaluators, per-request/per-task SQLAlchemy `AsyncSession` instances (never shared across tasks), and database-level uniqueness/row-level locking (`FOR UPDATE SKIP LOCKED` for recovery sweeps).
- **Test Strategy:** Asyncio concurrency stress test dispatching 200+ concurrent mixed events and verifying isolation and zero duplicate/missing audits (`tests/invariant/` in Phase 1).

### INV-09: Explicit Retry and Failure Handling
- **Guarantee:** Transient errors (e.g., DB timeout, LLM timeout) are retried up to `max_attempts >= 1` with explicit `next_attempt_at` scheduling under **at-least-once** outbox lease ownership (`locked_until` + `lease_token` fencing); exhausted failures transition explicitly to `DEAD_LETTER` with a sanitized `last_error_code`.
- **Enforcement:** Typed error hierarchy (`TransientProcessingError`, `PermanentValidationError`, `CriticalSafetyEvaluationError`, `OutboxLeaseLostError`, `InvalidOutboxTransitionError`) and PostgreSQL `CHECK` constraints (`attempt_count >= 0`, `lease_consistency`). No bare `except Exception: pass`.
- **Test Strategy:** Real PostgreSQL integration and concurrency tests verifying `RETRYING` -> `DEAD_LETTER` transitions, lease reclamation, stale-worker fencing, and `CHECK` constraint enforcement (`tests/integration/test_postgres_ingestion.py`, `tests/concurrency/test_postgres_concurrency.py`).

### INV-10: No Silent Loss of Accepted Events
- **Guarantee:** Every event acknowledged with `202 Accepted` reaches a terminal state (`COMPLETED` or `DEAD_LETTER`), never silently disappearing in an in-memory queue.
- **Enforcement:** DB-first persistence prior to `202` response + bounded queue backpressure (`503` if ingestion DB write fails or queue saturation policy triggers before commit) + startup reconciliation of stale `PENDING` rows.
- **Test Strategy:** Integration test verifying that events persisted while workers are paused are recovered and completed when workers start (`tests/integration/` in Phase 1).

### INV-11: No Duplicate Audit Records from Retried Submissions
- **Guarantee:** Network retries, client replays, or worker re-deliveries produce at most one `AuditRecord` per accepted `ingestion_event_id`.
- **Enforcement:** `UNIQUE (ingestion_event_id)` on `audit_records` in PostgreSQL in addition to `UNIQUE (source_system, idempotency_key)` on `ingestion_events`.
- **Test Strategy:** Adversarial duplicate-replay and worker-redelivery test asserting `COUNT(*) == 1` in `audit_records` (`tests/invariant/` in Phase 1).

### INV-12: Conversation Lifecycle State Machine, Safety Invariants A–G & Optimistic Concurrency
- **Guarantee:** Conversation state transitions follow the explicit 6-state matrix (`CREATED`, `ACTIVE`, `ESCALATION_PENDING`, `HANDED_OFF`, `COMPLETED`, `ABORTED`), terminal states (`COMPLETED`, `ABORTED`) are immutable, turn indices advance strictly monotonically (`last_processed_turn_index`), security flags (`caller_verified`, `disclosure_provided`, `explicit_confirmation`, `escalation_requested`) are modified only by `TrustedStateSignals` (never transcript text or untrusted ingestion metadata), and concurrent state updates are serialized atomically without double-applying replayed `triggering_event_id`s.
- **Enforcement:** `validate_state_transition`, `ConversationInvariantValidator` (`INV-A-SENSITIVE-VERIFICATION` through `INV-G-STATE-VERSION`), `ConversationStateService`, Stage 5 `DeterministicSafetyPolicyEvaluator`, and PostgreSQL `apply_transition_cas` (`WHERE state_version = :expected_state_version`, `UNIQUE (conversation_id, state_version)`, `UNIQUE (triggering_event_id)` in `conversation_state_transitions`).
- **Test Strategy:** Unit tests (`tests/unit/test_conversation_invariants.py`), adversarial bypass tests (`tests/adversarial/test_conversation_adversarial.py`), PostgreSQL integration tests (`tests/integration/test_postgres_conversation.py`), and PostgreSQL CAS concurrency tests (`tests/concurrency/test_postgres_conversation_concurrency.py`).

### INV-13: Tamper-Evident Hash-Chained Audit Ledger & Sanitized Evidence (Stage 7)
- **Guarantee:** Meaningful security and operational audit records are persisted append-only with sanitized non-transcript structured evidence (`<= 16,384` bytes), idempotent replay detection (`idempotency_key` + `canonical_payload_digest`), strictly serialized monotonic `chain_sequence`, and cryptographic SHA-256 linking from `GENESIS_HASH` (`"0" * 64`). Any row modification, deletion, or reordering is deterministically detected by `verify_audit_chain` / `AuditTrailService.verify_chain`.
- **Enforcement:** `AuditSanitizer`, `canonical_json_dumps`, `compute_audit_record_hash`, PostgreSQL `audit_chain_head` row locking (`SELECT ... FOR UPDATE`), atomic `audit_records` + head updates in `PostgresAuditRepository`, and `UNIQUE (idempotency_key)` / `UNIQUE (chain_sequence)` / `UNIQUE (record_hash)` constraints (`0005_durable_audit_trail`).
- **Test Strategy:** Unit (`tests/unit/test_audit_trail.py`), adversarial (`tests/adversarial/test_audit_adversarial.py`), PostgreSQL integration (`tests/integration/test_postgres_audit.py`), and PostgreSQL concurrency (`tests/concurrency/test_postgres_audit_concurrency.py`).
