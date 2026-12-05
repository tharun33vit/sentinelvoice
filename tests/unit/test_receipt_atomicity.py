"""Unit tests verifying atomic UoW transaction boundaries for processing receipts (Stage R3)."""

from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

import pytest

from sentinelvoice.audit import (
    AuditActorType,
    AuditEventCategory,
    AuditTrailService,
    AuditWriteResult,
)
from sentinelvoice.audit.hash_chain import GENESIS_HASH, compute_audit_record_hash
from sentinelvoice.audit.models import DurableAuditRecord
from sentinelvoice.domain.errors import DatabaseUnavailableError, StateVersionConflictError
from sentinelvoice.domain.models import EventType, OutboxRecord, OutboxStatus
from sentinelvoice.invariant_engine import (
    ConversationAggregate,
    ConversationOutboxHandler,
    ConversationState,
    ConversationStateService,
    ConversationTransitionAuditRecord,
    ConversationTransitionOutcome,
    TrustedSignalSource,
    TrustedStateSignals,
)
from sentinelvoice.policy_engine import (
    DeterministicSafetyPolicyEvaluator,
    build_default_policy_registry,
)
from sentinelvoice.processing.worker import RetryableHandlerError


class _AtomicMemoryConvRepo:
    def __init__(self) -> None:
        self.aggregates: dict[str, ConversationAggregate] = {}
        self.history: dict[str, list[ConversationTransitionAuditRecord]] = {}
        self.fail_on_advance: Exception | None = None

    async def get_aggregate(
        self,
        conversation_id: str,
        *,
        session: object | None = None,
    ) -> ConversationAggregate | None:
        _ = session
        return self.aggregates.get(conversation_id)

    async def get_transition_history(
        self,
        conversation_id: str,
        *,
        session: object | None = None,
    ) -> tuple[ConversationTransitionAuditRecord, ...]:
        _ = session
        return tuple(self.history.get(conversation_id, ()))

    async def create_conversation_atomic(
        self,
        *,
        conversation_id: str,
        agent_id: str,
        triggering_event_id: UUID,
        occurred_at_utc: datetime,
        transition_reason_code: str = "CONVERSATION_CREATED",
        caller_verified: bool = False,
        disclosure_provided: bool = False,
        explicit_confirmation: bool = False,
        escalation_requested: bool = False,
        session: object | None = None,
    ) -> ConversationTransitionOutcome:
        _ = session
        agg = ConversationAggregate(
            conversation_id=conversation_id,
            agent_id=agent_id,
            current_state=ConversationState.CREATED,
            state_version=1,
            last_processed_turn_index=None,
            caller_verified=caller_verified,
            disclosure_provided=disclosure_provided,
            explicit_confirmation=explicit_confirmation,
            escalation_requested=escalation_requested,
            created_at=occurred_at_utc,
            updated_at=occurred_at_utc,
        )
        tx = ConversationTransitionAuditRecord(
            id=uuid4(),
            conversation_id=conversation_id,
            previous_state=None,
            new_state=ConversationState.CREATED,
            transition_reason_code=transition_reason_code,
            triggering_event_id=triggering_event_id,
            state_version=1,
            turn_index_snapshot=None,
            occurred_at=occurred_at_utc,
            created_at=occurred_at_utc,
        )
        self.aggregates[conversation_id] = agg
        self.history[conversation_id] = [tx]
        return ConversationTransitionOutcome(
            aggregate=agg,
            audit_record=tx,
            invariant_results=(),
            deduplicated=False,
        )

    async def apply_transition_cas(
        self,
        *,
        conversation_id: str,
        expected_state_version: int,
        new_state: ConversationState,
        last_processed_turn_index: int | None,
        caller_verified: bool,
        disclosure_provided: bool,
        explicit_confirmation: bool,
        escalation_requested: bool,
        triggering_event_id: UUID,
        transition_reason_code: str,
        occurred_at_utc: datetime,
        session: object | None = None,
    ) -> ConversationTransitionOutcome:
        _ = session
        if self.fail_on_advance is not None:
            raise self.fail_on_advance
        agg = self.aggregates[conversation_id]
        if agg.state_version != expected_state_version:
            raise StateVersionConflictError()
        updated = agg.model_copy(
            update={
                "current_state": new_state,
                "state_version": agg.state_version + 1,
                "last_processed_turn_index": last_processed_turn_index,
                "caller_verified": caller_verified,
                "disclosure_provided": disclosure_provided,
                "explicit_confirmation": explicit_confirmation,
                "escalation_requested": escalation_requested,
                "updated_at": occurred_at_utc,
            }
        )
        tx = ConversationTransitionAuditRecord(
            id=uuid4(),
            conversation_id=conversation_id,
            previous_state=agg.current_state,
            new_state=new_state,
            transition_reason_code=transition_reason_code,
            triggering_event_id=triggering_event_id,
            state_version=updated.state_version,
            turn_index_snapshot=last_processed_turn_index,
            occurred_at=occurred_at_utc,
            created_at=occurred_at_utc,
        )
        self.aggregates[conversation_id] = updated
        self.history[conversation_id].append(tx)
        return ConversationTransitionOutcome(
            aggregate=updated,
            audit_record=tx,
            invariant_results=(),
            deduplicated=False,
        )


class _AtomicMemoryAuditRepo:
    def __init__(self) -> None:
        self.records: list[DurableAuditRecord] = []
        self.fail_on_call_index: int | None = None
        self.calls = 0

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
        self.calls += 1
        if self.fail_on_call_index is not None and self.calls == self.fail_on_call_index:
            raise DatabaseUnavailableError("audit write failed")
        for rec in self.records:
            if rec.idempotency_key == idempotency_key:
                return AuditWriteResult(record=rec, deduplicated=True)
        seq = len(self.records) + 1
        prev = self.records[-1].record_hash if self.records else GENESIS_HASH
        rec_hash = compute_audit_record_hash(
            audit_id=audit_id,
            chain_sequence=seq,
            recorded_at=recorded_at,
            canonical_payload_digest=canonical_payload_digest,
            previous_hash=prev,
        )
        rec = DurableAuditRecord(
            audit_id=audit_id,
            chain_sequence=seq,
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
            previous_hash=prev,
            record_hash=rec_hash,
        )
        self.records.append(rec)
        return AuditWriteResult(record=rec, deduplicated=False)


class _AtomicMemoryReceiptRepo:
    def __init__(self) -> None:
        self.receipts: dict[UUID, tuple[UUID, str]] = {}
        self.fail_with: Exception | None = None

    async def record_receipt_idempotent(
        self,
        *,
        ingestion_event_id: UUID,
        outbox_event_id: UUID,
        handler_name: str,
        processed_at: datetime,
        session: object | None = None,
    ) -> bool:
        assert session is not None
        _ = processed_at
        if self.fail_with is not None:
            raise self.fail_with
        if ingestion_event_id in self.receipts:
            return False
        self.receipts[ingestion_event_id] = (outbox_event_id, handler_name)
        return True


class _AtomicSpyUoW:
    def __init__(
        self,
        *,
        conv_repo: _AtomicMemoryConvRepo,
        audit_repo: _AtomicMemoryAuditRepo,
        receipt_repo: _AtomicMemoryReceiptRepo,
    ) -> None:
        self._conv_repo = conv_repo
        self._audit_repo = audit_repo
        self._receipt_repo = receipt_repo
        self.commits = 0
        self.rollbacks = 0

    @asynccontextmanager
    async def transaction(self) -> Any:
        snap_aggs = dict(self._conv_repo.aggregates)
        snap_hist = {k: list(v) for k, v in self._conv_repo.history.items()}
        snap_audit = list(self._audit_repo.records)
        snap_receipts = dict(self._receipt_repo.receipts)
        try:
            yield object()
            self.commits += 1
        except Exception:
            self.rollbacks += 1
            self._conv_repo.aggregates = snap_aggs
            self._conv_repo.history = snap_hist
            self._audit_repo.records = snap_audit
            self._receipt_repo.receipts = snap_receipts
            raise


def _make_outbox_record(*, conversation_id: str = "conv-receipt-u1") -> OutboxRecord:
    now = datetime(2026, 12, 4, 12, 0, 0, tzinfo=UTC)
    ev_id = uuid4()
    return OutboxRecord(
        id=uuid4(),
        ingestion_event_id=ev_id,
        event_type=EventType.CONVERSATION_STARTED,
        payload={
            "event_id": str(ev_id),
            "source_system": "voice-gw",
            "idempotency_key": f"k-{ev_id}",
            "conversation_id": conversation_id,
            "agent_id": "agent-1",
            "event_type": "conversation.started",
            "occurred_at_utc": now.isoformat(),
            "received_at_utc": now.isoformat(),
            "payload_digest": "c" * 64,
            "normalization_version": "nfc-v1",
            "turns": [
                {
                    "turn_index": 0,
                    "speaker": "caller",
                    "text": "Hello",
                    "original_text": "Hello",
                    "control_chars_stripped": 0,
                    "timestamp_utc": now.isoformat(),
                }
            ],
            "metadata": {},
        },
        status=OutboxStatus.PROCESSING,
        attempt_count=0,
        reclaim_count=0,
        next_attempt_at=now,
        locked_until=now,
        lease_token=uuid4(),
        last_error_code=None,
        created_at=now,
        processed_at=None,
    )


def _build_stack() -> tuple[
    ConversationOutboxHandler,
    _AtomicMemoryConvRepo,
    _AtomicMemoryAuditRepo,
    _AtomicMemoryReceiptRepo,
    _AtomicSpyUoW,
]:
    conv_repo = _AtomicMemoryConvRepo()
    audit_repo = _AtomicMemoryAuditRepo()
    receipt_repo = _AtomicMemoryReceiptRepo()
    uow = _AtomicSpyUoW(conv_repo=conv_repo, audit_repo=audit_repo, receipt_repo=receipt_repo)
    audit_svc = AuditTrailService(repository=audit_repo)  # type: ignore[arg-type]
    state_svc = ConversationStateService(
        repository=conv_repo,  # type: ignore[arg-type]
        policy_evaluator=DeterministicSafetyPolicyEvaluator(
            build_default_policy_registry("v1.0.0")
        ),
        audit_service=audit_svc,
        unit_of_work=uow,  # type: ignore[arg-type]
    )
    handler = ConversationOutboxHandler(
        state_svc,
        receipt_repository=receipt_repo,  # type: ignore[arg-type]
        unit_of_work=uow,  # type: ignore[arg-type]
    )
    return handler, conv_repo, audit_repo, receipt_repo, uow


async def test_handler_fails_closed_when_receipt_repo_or_uow_missing() -> None:
    """Missing receipt_repository or unit_of_work fails closed with RetryableHandlerError."""
    conv_repo = _AtomicMemoryConvRepo()
    audit_repo = _AtomicMemoryAuditRepo()
    receipt_repo = _AtomicMemoryReceiptRepo()
    uow = _AtomicSpyUoW(conv_repo=conv_repo, audit_repo=audit_repo, receipt_repo=receipt_repo)
    state_svc = ConversationStateService(
        repository=conv_repo,  # type: ignore[arg-type]
        policy_evaluator=DeterministicSafetyPolicyEvaluator(
            build_default_policy_registry("v1.0.0")
        ),
        audit_service=AuditTrailService(repository=audit_repo),  # type: ignore[arg-type]
        unit_of_work=uow,  # type: ignore[arg-type]
    )
    rec = _make_outbox_record()

    no_receipt_handler = ConversationOutboxHandler(state_svc, unit_of_work=uow)  # type: ignore[arg-type]
    with pytest.raises(RetryableHandlerError) as exc_receipt:
        await no_receipt_handler.handle(rec)
    assert exc_receipt.value.error_code == "RECEIPT_REPOSITORY_NOT_CONFIGURED"

    no_uow_handler = ConversationOutboxHandler(
        state_svc,
        receipt_repository=receipt_repo,  # type: ignore[arg-type]
    )
    with pytest.raises(RetryableHandlerError) as exc_uow:
        await no_uow_handler.handle(rec)
    assert exc_uow.value.error_code == "UNIT_OF_WORK_NOT_CONFIGURED"
    assert not conv_repo.aggregates
    assert not audit_repo.records
    assert not receipt_repo.receipts


async def test_receipt_failure_rolls_back_business_state_and_audit() -> None:
    """Failure in receipt persistence rolls back state transitions and audit records together."""
    handler, conv_repo, audit_repo, receipt_repo, uow = _build_stack()
    receipt_repo.fail_with = DatabaseUnavailableError("receipt write failure")
    rec = _make_outbox_record(conversation_id="conv-rb-receipt")

    with pytest.raises(RetryableHandlerError) as exc_info:
        await handler.handle(rec)
    assert exc_info.value.error_code == "DATABASE_UNAVAILABLE"

    assert uow.commits == 0
    assert uow.rollbacks == 1
    assert conv_repo.aggregates == {}
    assert conv_repo.history == {}
    assert audit_repo.records == []
    assert receipt_repo.receipts == {}


async def test_business_and_audit_failures_leave_no_receipt_or_partial_state() -> None:
    """Failures in conversation CAS or audit persistence must never commit a receipt."""
    # Audit failure during advance
    handler_audit_fail, conv_repo_a, audit_repo_a, receipt_repo_a, uow_a = _build_stack()
    audit_repo_a.fail_on_call_index = 2
    rec_a = _make_outbox_record(conversation_id="conv-rb-audit")
    with pytest.raises(RetryableHandlerError):
        await handler_audit_fail.handle(rec_a)
    assert uow_a.commits == 0
    assert uow_a.rollbacks == 1
    assert conv_repo_a.aggregates == {}
    assert audit_repo_a.records == []
    assert receipt_repo_a.receipts == {}

    # Business-state failure during advance
    handler_biz_fail, conv_repo_b, audit_repo_b, receipt_repo_b, uow_b = _build_stack()
    conv_repo_b.fail_on_advance = StateVersionConflictError()
    rec_b = _make_outbox_record(conversation_id="conv-rb-biz")
    with pytest.raises(RetryableHandlerError) as exc_biz:
        await handler_biz_fail.handle(rec_b)
    assert exc_biz.value.error_code == "STATE_VERSION_CONFLICT"
    assert uow_b.commits == 0
    assert uow_b.rollbacks == 1
    assert conv_repo_b.aggregates == {}
    assert audit_repo_b.records == []
    assert receipt_repo_b.receipts == {}


async def test_duplicate_outbox_delivery_is_idempotent_across_state_audit_and_receipt() -> None:
    """Re-delivering the exact same OutboxRecord preserves single state, audit, and receipt."""
    handler, conv_repo, audit_repo, receipt_repo, uow = _build_stack()
    rec = _make_outbox_record(conversation_id="conv-idemp-u1")

    await handler.handle(rec)
    await handler.handle(rec)

    assert uow.commits == 2
    assert uow.rollbacks == 0
    assert conv_repo.aggregates["conv-idemp-u1"].current_state == ConversationState.ACTIVE
    assert conv_repo.aggregates["conv-idemp-u1"].state_version == 2
    assert len(conv_repo.history["conv-idemp-u1"]) == 2
    assert len(audit_repo.records) == 2
    assert len(receipt_repo.receipts) == 1
    assert rec.ingestion_event_id in receipt_repo.receipts

    _ = (TrustedSignalSource, TrustedStateSignals)
