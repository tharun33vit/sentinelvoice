"""Unit tests for audit sanitization, canonical serialization, and hash-chain verification."""

import hashlib
import hmac
from datetime import UTC, datetime, timedelta, timezone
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
    build_canonical_content_payload,
    canonical_json_dumps,
    compute_audit_record_hash,
    compute_canonical_payload_digest,
    sanitize_identifier,
    sanitize_reason_code,
    sanitize_structured_evidence,
    verify_audit_chain,
)
from sentinelvoice.domain.errors import AuditConflictError, AuditSanitizationError


class _InMemoryAuditRepo:
    """Unit-test-local append-only audit repository double."""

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


@pytest.mark.unit
def test_canonical_serialization_and_hash_determinism() -> None:
    """Key order and non-UTC timezone offsets produce identical canonical digests & hashes."""
    assert GENESIS_HASH == "0" * 64
    event_id = UUID("11111111-1111-4111-8111-111111111111")
    audit_id = UUID("22222222-2222-4222-8222-222222222222")
    ist = timezone(timedelta(hours=5, minutes=30))
    occurred_utc = datetime(2026, 12, 4, 10, 0, 0, tzinfo=UTC)
    occurred_ist = occurred_utc.astimezone(ist)
    recorded_utc = datetime(2026, 12, 4, 10, 0, 1, tzinfo=UTC)

    payload_a = build_canonical_content_payload(
        event_id=event_id,
        conversation_id="conv-1",
        ingestion_event_id=None,
        outbox_event_id=None,
        event_type=AuditEventCategory.POLICY_EVALUATED,
        actor_type=AuditActorType.POLICY_ENGINE.value,
        actor_reference="agent-1",
        action_category="financial_transaction",
        decision_outcome="block",
        policy_version="v1.0.0",
        policy_set_digest=hashlib.sha256(b"policy").hexdigest(),
        reason_code="MISSING_VERIFICATION",
        structured_evidence={"b": 2, "a": 1},
        occurred_at=occurred_utc,
        correlation_id="corr-1",
        idempotency_key="idem-1",
    )
    payload_b = build_canonical_content_payload(
        event_id=event_id,
        conversation_id="conv-1",
        ingestion_event_id=None,
        outbox_event_id=None,
        event_type=AuditEventCategory.POLICY_EVALUATED,
        actor_type=AuditActorType.POLICY_ENGINE.value,
        actor_reference="agent-1",
        action_category="financial_transaction",
        decision_outcome="block",
        policy_version="v1.0.0",
        policy_set_digest=hashlib.sha256(b"policy").hexdigest(),
        reason_code="MISSING_VERIFICATION",
        structured_evidence={"a": 1, "b": 2},
        occurred_at=occurred_ist,
        correlation_id="corr-1",
        idempotency_key="idem-1",
    )

    assert canonical_json_dumps(payload_a) == canonical_json_dumps(payload_b)
    digest_a = compute_canonical_payload_digest(payload_a)
    digest_b = compute_canonical_payload_digest(payload_b)
    assert digest_a == digest_b

    hash_a = compute_audit_record_hash(
        audit_id=audit_id,
        chain_sequence=1,
        recorded_at=recorded_utc,
        canonical_payload_digest=digest_a,
        previous_hash=GENESIS_HASH,
    )
    hash_b = compute_audit_record_hash(
        audit_id=audit_id,
        chain_sequence=1,
        recorded_at=recorded_utc.astimezone(ist),
        canonical_payload_digest=digest_b,
        previous_hash=GENESIS_HASH,
    )
    assert hash_a == hash_b
    assert len(hash_a) == 64


@pytest.mark.unit
async def test_hash_chain_verification_and_checkpoint() -> None:
    """Full and checkpoint verification succeed and detect tampering, gaps, and reordering."""
    repo = _InMemoryAuditRepo()
    t0 = datetime(2026, 12, 4, 12, 0, 0, tzinfo=UTC)
    service = AuditTrailService(repository=repo, clock=lambda: t0)

    categories = (
        AuditEventCategory.INGESTION_ACCEPTED,
        AuditEventCategory.POLICY_EVALUATED,
        AuditEventCategory.ACTION_ALLOWED,
        AuditEventCategory.CONVERSATION_COMPLETED,
    )
    for idx, cat in enumerate(categories):
        res = await service.record_event(
            AuditEntryInput(
                event_id=uuid4(),
                conversation_id="conv-chain",
                event_type=cat,
                actor_type=AuditActorType.POLICY_ENGINE,
                actor_reference="agent-chain",
                reason_code=f"STEP_{idx + 1}",
                structured_evidence={"step": idx + 1},
                occurred_at=t0 + timedelta(seconds=idx),
                recorded_at=t0 + timedelta(seconds=idx, milliseconds=10),
                correlation_id="corr-chain",
                idempotency_key=f"chain-{idx + 1}",
            )
        )
        assert not res.deduplicated
        assert res.record.chain_sequence == idx + 1

    full_report = await service.verify_chain()
    assert full_report.valid is True
    assert full_report.checked_records == 4
    assert full_report.start_sequence == 1
    assert full_report.end_sequence == 4
    assert full_report.latest_hash == repo.records[-1].record_hash

    checkpoint_report = await service.verify_chain(from_sequence=3)
    assert checkpoint_report.valid is True
    assert checkpoint_report.checked_records == 2
    assert checkpoint_report.start_sequence == 3
    assert checkpoint_report.expected_anchor_hash == repo.records[1].record_hash

    # Modified record
    tampered = repo.records[1].model_copy(update={"reason_code": "TAMPERED"})
    mod_report = verify_audit_chain([repo.records[0], tampered, repo.records[2], repo.records[3]])
    assert mod_report.valid is False
    assert mod_report.first_invalid is not None
    assert mod_report.first_invalid.chain_sequence == 2
    assert mod_report.first_invalid.reason_code == AuditChainFailureReason.PAYLOAD_DIGEST_MISMATCH

    # Missing record
    gap_report = verify_audit_chain([repo.records[0], repo.records[2], repo.records[3]])
    assert gap_report.valid is False
    assert gap_report.first_invalid is not None
    assert gap_report.first_invalid.chain_sequence == 3
    assert gap_report.first_invalid.reason_code == AuditChainFailureReason.SEQUENCE_GAP

    # Reordered records
    reordered_report = verify_audit_chain(
        [repo.records[0], repo.records[2], repo.records[1], repo.records[3]]
    )
    assert reordered_report.valid is False
    assert reordered_report.first_invalid is not None
    assert reordered_report.first_invalid.reason_code == AuditChainFailureReason.SEQUENCE_GAP


@pytest.mark.unit
def test_sanitizer_redaction_limits_and_unsupported_values() -> None:
    """Sanitizer recursively redacts secrets/transcripts and rejects invalid values/sizes."""
    sanitized = sanitize_structured_evidence(
        {
            "rule_id": "RULE_1",
            "api_key": "sk-secret-value",
            "nested": {
                "password": "hunter2",
                "transcript": "My SSN is 123-45-6789",
                "details": [
                    {"access_token": "tok-abc", "safe_metric": 42},
                    ("tuple-ok", {"card_number": "4111222233334444"}),
                ],
            },
        }
    )
    assert sanitized["rule_id"] == "RULE_1"
    assert sanitized["api_key"] == REDACTED_PLACEHOLDER
    assert sanitized["nested"]["password"] == REDACTED_PLACEHOLDER
    assert sanitized["nested"]["transcript"] == REDACTED_PLACEHOLDER
    assert sanitized["nested"]["details"][0]["access_token"] == REDACTED_PLACEHOLDER
    assert sanitized["nested"]["details"][0]["safe_metric"] == 42
    assert sanitized["nested"]["details"][1][1]["card_number"] == REDACTED_PLACEHOLDER

    assert sanitize_reason_code("missing verification!") == "MISSING_VERIFICATION"
    assert sanitize_identifier(" agent-01 ", field_name="actor_reference") == "agent-01"

    with pytest.raises(AuditSanitizationError, match="Unsupported value type"):
        sanitize_structured_evidence({"raw": b"binary-bytes"})

    with pytest.raises(AuditSanitizationError, match="Unsupported value type"):
        sanitize_structured_evidence({"bad_set": {1, 2, 3}})

    with pytest.raises(AuditSanitizationError, match="exceeds maximum allowed"):
        sanitize_structured_evidence(
            {"note": "x" * 200},
            max_evidence_bytes=64,
        )


@pytest.mark.unit
async def test_audit_service_queries_and_empty_chain() -> None:
    """AuditTrailService queries by conversation/correlation and verifies empty chains."""
    repo = _InMemoryAuditRepo()
    t0 = datetime(2026, 12, 4, 12, 30, 0, tzinfo=UTC)
    service = AuditTrailService(repository=repo, clock=lambda: t0)

    empty_report = await service.verify_chain()
    assert empty_report.valid is True
    assert empty_report.checked_records == 0
    assert empty_report.latest_hash == GENESIS_HASH

    missing_ckpt = await service.verify_chain(from_sequence=2)
    assert missing_ckpt.valid is False
    assert missing_ckpt.first_invalid is not None
    assert missing_ckpt.first_invalid.reason_code == AuditChainFailureReason.SEQUENCE_GAP

    await service.record_event(
        AuditEntryInput(
            event_id=uuid4(),
            conversation_id="conv-q1",
            event_type=AuditEventCategory.INGESTION_ACCEPTED,
            actor_type=AuditActorType.INGESTION_GATEWAY,
            actor_reference="gw-1",
            reason_code="ACCEPTED",
            structured_evidence={"turns": "raw should redact", "count": 1},
            occurred_at=t0,
            correlation_id="corr-q1",
            idempotency_key="q1-1",
        )
    )
    conv = await service.get_conversation_audit_trail("conv-q1")
    corr = await service.get_correlation_audit_trail("corr-q1")
    assert len(conv) == 1
    assert len(corr) == 1
    assert conv[0].structured_evidence["turns"] == REDACTED_PLACEHOLDER
    assert conv[0].structured_evidence["count"] == 1
