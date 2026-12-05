# ADR 0003: Single Serialized SHA-256 Audit Hash Chain with PostgreSQL Chain-Head Locking

- **Status:** Accepted (Phase 2, Stage 7)
- **Date:** 2026-12-04
- **Context:** SentinelVoice must persist sanitized security, policy, invariant, and outbox lifecycle decisions in an append-only tamper-evident ledger while supporting concurrent async workers and safe at-least-once retries without losing chain continuity or creating duplicate entries.

---

## Decision

1. **Authoritative Chain Anchor in PostgreSQL (`audit_chain_head`):**
   - Maintain a singleton anchor row (`chain_id = 'global'`, `head_sequence`, `head_hash`) initialized to `(0, "0" * 64)`.
   - Never cache the chain head in application memory.
   - Serialize concurrent writers via `SELECT ... FOR UPDATE` on `audit_chain_head` inside the same ACID transaction that inserts `audit_records` (`flush()` before advancing `audit_chain_head`), ensuring failed transactions roll back cleanly without leaving gaps.

2. **Two-Layer Deterministic Digest & Hash Chain (`SHA-256`):**
   - `canonical_payload_digest`: SHA-256 over canonical sorted JSON (`audit-content-v1`, rejecting non-finite floats, UTC ISO-8601 microsecond timestamps) of semantic audit fields + `idempotency_key`. This enables deterministic replay vs. conflict (`AuditConflictError`) discrimination even if worker retries occur at a different `recorded_at`.
   - `record_hash`: SHA-256 over `audit-chain-v1` (`audit_id`, `chain_sequence`, `recorded_at`, `canonical_payload_digest`, `previous_hash`), guaranteeing any mutation, removal, duplication, or reordering breaks verification (`AuditTrailService.verify_chain`).

3. **Data Minimization Prior to Hashing:**
   - All `structured_evidence` is sanitized (`AuditSanitizer`) before hashing and persistence so secrets, PII/PCI fields, and raw transcripts never enter `audit_records` or `canonical_payload_digest`.

---

## Threat Limitation & Future External Anchoring

- **Privileged DBA Threat Limitation:** A privileged PostgreSQL superuser or DBA with `UPDATE`/`DELETE` rights on both `audit_records` and `audit_chain_head` can delete entries or rewrite and re-hash the entire chain consistently from `GENESIS_HASH` (or an earlier row).
- **Mitigation Path:** Restrict normal runtime DB roles to `INSERT`/`SELECT` on `audit_records` and `SELECT`/`UPDATE` on `audit_chain_head` only, and add periodic external anchoring (publishing `(head_sequence, head_hash, timestamp)` signed by an HSM/KMS key or written to append-only object storage with Object Lock / WORM) so any historical rewrite is detectable by comparing against the external anchor.

## Performance Tradeoffs

- Locking a single `audit_chain_head` row serializes audit inserts globally. For the baseline 100,000 calls/day envelope (~1.2–25 calls/sec), single-row locking in PostgreSQL adds negligible contention when kept short (zero external I/O inside transaction). At 10x–100x scale, SentinelVoice can partition into independent per-tenant or daily sub-chains (`chain_id = f"tenant:{id}"` / `date`) or batch writes into Merkle trees without redesigning canonical verification.
