"""Adversarial tests for audit trail tampering, secret injection, non-finite inputs, and replays."""

import hmac
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import pytest

from sentinelvoice.audit import (
    GENESIS_HASH,
    REDACTED_PLACEHOLDER,
    AuditActorType,
    AuditChainFailureReason,
    AuditChainHeadState,
    AuditEntryInput,
    AuditEventCategory,
    AuditTrailService,
    AuditWriteResult,
    DurableAuditRecord,
    canonical_json_dumps,
    compute_audit_record_hash,
    sanitize_structured_evidence,
    verify_audit_chain,
)
from sentinelvoice.domain.errors import AuditConflictError, AuditSanitizationError


class _InMemoryAuditRepo:
    """Adversarial-test-local append-only audit repository double."""

    def __init__(self) -> None:
        self.records: list[DurableAuditRecord] = []
        self.head_sequence: int = 0
        self.head_hash: str = GENESIS_HASH

    async def append_audit_record(
        self,
        *,
        audit_id: UUID,
        event_id: UUID,
        conversation_id: str | None,
        ingestion_event_id: UUID | None,
        outbox_event_id: UUID | None,
        event_type: AuditEventCategory,
        actor_type: AuditActorType,
        actor_reference: str,
        action_category: str | None,
        decision_outcome: str | None,
        policy_version: str | None,
        policy_set_digest: str | None,
        reason_code: str,
        structured_evidence: dict[str, Any],
        occurred_at: datetime,
        recorded_at: datetime,
        correlation_id: str,
        idempotency_key: str,
        canonical_payload_digest: str,
        session: object | None = None,
    ) -> AuditWriteResult:
        _ = session
        for existing in self.records:
            if existing.idempotency_key == idempotency_key:
                if not hmac.compare_digest(
                    existing.canonical_payload_digest,
                    canonical_payload_digest,
                ):
                    raise AuditConflictError()
                return AuditWriteResult(record=existing, deduplicated=True)

        next_seq = self.head_sequence + 1
        previous_hash = self.head_hash
        record_hash = compute_audit_record_hash(
            audit_id=audit_id,
            chain_sequence=next_seq,
            recorded_at=recorded_at,
            canonical_payload_digest=canonical_payload_digest,
            previous_hash=previous_hash,
        )
        record = DurableAuditRecord(
            audit_id=audit_id,
            chain_sequence=next_seq,
            event_id=event_id,
            conversation_id=conversation_id,
            ingestion_event_id=ingestion_event_id,
            outbox_event_id=outbox_event_id,
            event_type=event_type,
            actor_type=actor_type,
            actor_reference=actor_reference,
            action_category=action_category,
            decision_outcome=decision_outcome,
            policy_version=policy_version,
            policy_set_digest=policy_set_digest,
            reason_code=reason_code,
            structured_evidence=dict(structured_evidence),
            occurred_at=occurred_at,
            recorded_at=recorded_at,
            correlation_id=correlation_id,
            idempotency_key=idempotency_key,
            canonical_payload_digest=canonical_payload_digest,
            previous_hash=previous_hash,
            record_hash=record_hash,
        )
        self.records.append(record)
        self.head_sequence = next_seq
        self.head_hash = record_hash
        return AuditWriteResult(record=record, deduplicated=False)

    async def get_by_idempotency_key(self, idempotency_key: str) -> DurableAuditRecord | None:
        return next((r for r in self.records if r.idempotency_key == idempotency_key), None)

    async def list_by_conversation_id(self, conversation_id: str) -> tuple[DurableAuditRecord, ...]:
        return tuple(r for r in self.records if r.conversation_id == conversation_id)

    async def list_by_correlation_id(self, correlation_id: str) -> tuple[DurableAuditRecord, ...]:
        return tuple(r for r in self.records if r.correlation_id == correlation_id)

    async def list_chain_records(
        self,
        *,
        from_sequence: int | None = None,
        limit: int | None = None,
    ) -> tuple[DurableAuditRecord, ...]:
        filtered = [
            r for r in self.records if from_sequence is None or r.chain_sequence >= from_sequence
        ]
        if limit is not None:
            filtered = filtered[:limit]
        return tuple(filtered)

    async def get_record_hash_by_sequence(self, chain_sequence: int) -> str | None:
        return next(
            (r.record_hash for r in self.records if r.chain_sequence == chain_sequence),
            None,
        )

    async def get_chain_head(self) -> AuditChainHeadState:
        return AuditChainHeadState(
            chain_id="global",
            head_sequence=self.head_sequence,
            head_hash=self.head_hash,
        )


def _make_record_service() -> tuple[_InMemoryAuditRepo, AuditTrailService]:
    repo = _InMemoryAuditRepo()
    t0 = datetime(2026, 12, 4, 14, 0, 0, tzinfo=UTC)
    return repo, AuditTrailService(repository=repo, clock=lambda: t0)


async def _seed_three_records() -> tuple[_InMemoryAuditRepo, AuditTrailService]:
    repo, service = _make_record_service()
    t0 = datetime(2026, 12, 4, 14, 0, 0, tzinfo=UTC)
    for idx in range(3):
        await service.record_event(
            AuditEntryInput(
                event_id=uuid4(),
                conversation_id="conv-adv",
                event_type=AuditEventCategory.CONVERSATION_STATE_CHANGED,
                actor_type=AuditActorType.INVARIANT_ENGINE,
                actor_reference="agent-adv",
                reason_code=f"STATE_ADV_{idx}",
                structured_evidence={"step": idx, "verified": True},
                occurred_at=t0 + timedelta(seconds=idx),
                recorded_at=t0 + timedelta(seconds=idx),
                correlation_id="corr-adv",
                idempotency_key=f"adv-key-{idx}",
            )
        )
    return repo, service


@pytest.mark.adversarial
async def test_tampered_reason_modified_evidence_reordered_and_removed_records_detected() -> None:
    """Any post-write alteration, removal, or reordering invalidates hash verification."""
    repo, _ = await _seed_three_records()
    records = repo.records

    # 1. Tampered reason_code
    tampered_reason = records[1].model_copy(update={"reason_code": "FORGED_ALLOW"})
    res_reason = verify_audit_chain([records[0], tampered_reason, records[2]])
    assert not res_reason.valid
    assert res_reason.first_invalid is not None
    assert res_reason.first_invalid.chain_sequence == 2
    assert res_reason.first_invalid.reason_code == AuditChainFailureReason.PAYLOAD_DIGEST_MISMATCH

    # 2. Modified structured_evidence
    tampered_ev = records[2].model_copy(
        update={"structured_evidence": {"step": 2, "verified": False}}
    )
    res_ev = verify_audit_chain([records[0], records[1], tampered_ev])
    assert not res_ev.valid
    assert res_ev.first_invalid is not None
    assert res_ev.first_invalid.chain_sequence == 3
    assert res_ev.first_invalid.reason_code == AuditChainFailureReason.PAYLOAD_DIGEST_MISMATCH

    # 3. Tampered record_hash alone
    bad_hash = records[0].model_copy(update={"record_hash": "f" * 64})
    res_hash = verify_audit_chain([bad_hash, records[1], records[2]])
    assert not res_hash.valid
    assert res_hash.first_invalid is not None
    assert res_hash.first_invalid.chain_sequence == 1
    assert res_hash.first_invalid.reason_code == AuditChainFailureReason.RECORD_HASH_MISMATCH

    # 4. Removed first record (gap + wrong anchor)
    res_removed_first = verify_audit_chain([records[1], records[2]])
    assert not res_removed_first.valid
    assert res_removed_first.first_invalid is not None
    assert res_removed_first.first_invalid.reason_code == AuditChainFailureReason.SEQUENCE_GAP

    # 5. Reordered sequence swap (records[0], records[2], records[1])
    res_reordered = verify_audit_chain([records[0], records[2], records[1]])
    assert not res_reordered.valid
    assert res_reordered.first_invalid is not None
    assert res_reordered.first_invalid.reason_code == AuditChainFailureReason.SEQUENCE_GAP

    # 6. Swapped sequence numbers keeping old hashes
    swapped_seq = records[1].model_copy(update={"chain_sequence": 1, "previous_hash": GENESIS_HASH})
    res_swapped = verify_audit_chain([swapped_seq])
    assert not res_swapped.valid
    assert res_swapped.first_invalid is not None
    assert res_swapped.first_invalid.reason_code == AuditChainFailureReason.RECORD_HASH_MISMATCH


@pytest.mark.adversarial
def test_malicious_nested_secrets_non_finite_numbers_and_oversized_evidence() -> None:
    """Deeply nested secrets are masked, and NaN/Inf, deep recursion, or oversized maps fail."""
    deep_safe: dict[str, Any] = {
        "outer": [
            (
                "item",
                {
                    "bearer_token": "secret-jwt",
                    "client_secret": "very-secret",
                    "raw_transcript": "do not persist conversation transcript",
                    "pan": "4242424242424242",
                },
            )
        ]
    }
    clean = sanitize_structured_evidence(deep_safe)
    inner = clean["outer"][0][1]
    assert inner == {
        "bearer_token": REDACTED_PLACEHOLDER,
        "client_secret": REDACTED_PLACEHOLDER,
        "raw_transcript": REDACTED_PLACEHOLDER,
        "pan": REDACTED_PLACEHOLDER,
    }

    for bad_float in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(AuditSanitizationError, match="non-finite"):
            sanitize_structured_evidence({"score": bad_float})
        with pytest.raises(AuditSanitizationError, match="Non-finite"):
            canonical_json_dumps({"score": bad_float})

    # Excessive nesting depth
    nested: dict[str, Any] = {"leaf": 1}
    for _ in range(20):
        nested = {"child": nested}
    with pytest.raises(AuditSanitizationError, match="depth"):
        sanitize_structured_evidence(nested)

    # Oversized evidence payload
    with pytest.raises(AuditSanitizationError, match="exceeds maximum allowed"):
        sanitize_structured_evidence({"blob": "a" * 20_000})


@pytest.mark.adversarial
async def test_replayed_and_conflicting_audit_identifiers() -> None:
    """Legitimate replay deduplicates cleanly; conflicting replay raises AuditConflictError."""
    repo, service = _make_record_service()
    t0 = datetime(2026, 12, 4, 14, 0, 0, tzinfo=UTC)
    event_id = UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")

    first = await service.record_event(
        AuditEntryInput(
            event_id=event_id,
            conversation_id="conv-replay",
            event_type=AuditEventCategory.ACTION_BLOCKED,
            actor_type=AuditActorType.POLICY_ENGINE,
            actor_reference="agent-1",
            action_category="financial_transaction",
            decision_outcome="block",
            policy_version="v1.0.0",
            reason_code="POLICY_DENY",
            structured_evidence={"matched_policy_ids": ["POL-FIN-001"]},
            occurred_at=t0,
            correlation_id="corr-replay",
            idempotency_key="audit-idem-1",
        )
    )
    assert first.deduplicated is False
    assert repo.head_sequence == 1

    # Replay with different wall-clock recorded_at still matches canonical content digest
    replay = await service.record_event(
        AuditEntryInput(
            event_id=event_id,
            conversation_id="conv-replay",
            event_type=AuditEventCategory.ACTION_BLOCKED,
            actor_type=AuditActorType.POLICY_ENGINE,
            actor_reference="agent-1",
            action_category="financial_transaction",
            decision_outcome="block",
            policy_version="v1.0.0",
            reason_code="POLICY_DENY",
            structured_evidence={"matched_policy_ids": ["POL-FIN-001"]},
            occurred_at=t0,
            recorded_at=t0 + timedelta(minutes=5),
            correlation_id="corr-replay",
            idempotency_key="audit-idem-1",
        )
    )
    assert replay.deduplicated is True
    assert replay.record.audit_id == first.record.audit_id
    assert repo.head_sequence == 1

    # Conflicting mutation under same idempotency_key raises AuditConflictError
    with pytest.raises(AuditConflictError):
        await service.record_event(
            AuditEntryInput(
                event_id=event_id,
                conversation_id="conv-replay",
                event_type=AuditEventCategory.ACTION_ALLOWED,
                actor_type=AuditActorType.POLICY_ENGINE,
                actor_reference="agent-1",
                action_category="financial_transaction",
                decision_outcome="allow",
                policy_version="v1.0.0",
                reason_code="POLICY_ALLOW_FORGED",
                structured_evidence={"matched_policy_ids": []},
                occurred_at=t0,
                correlation_id="corr-replay",
                idempotency_key="audit-idem-1",
            )
        )
    assert repo.head_sequence == 1
    assert isinstance(first.record, DurableAuditRecord)
