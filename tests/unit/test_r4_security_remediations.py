"""Focused unit and ASGI regression tests for R4 Step 1B findings F-01 through F-06."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import UUID, uuid4

import pytest
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr, ValidationError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from sentinelvoice.audit import (
    GENESIS_HASH,
    AuditActorType,
    AuditChainFailureReason,
    AuditChainHeadState,
    AuditEntryInput,
    AuditEventCategory,
    AuditTrailService,
    AuditWriteResult,
    DurableAuditRecord,
    compute_audit_record_hash,
)
from sentinelvoice.config.settings import Settings
from sentinelvoice.domain.errors import (
    AuditPersistenceError,
    InvalidConversationTransitionError,
    InvariantViolationError,
    PermanentValidationError,
    StateVersionConflictError,
)
from sentinelvoice.domain.models import (
    EventStatus,
    NormalizedConversationEvent,
    Severity,
)
from sentinelvoice.ingestion.interfaces import IngestionReceipt, RawConversationPayload
from sentinelvoice.ingestion.service import EventIngestionService
from sentinelvoice.invariant_engine import (
    ConversationAggregate,
    ConversationInvariantValidator,
    ConversationState,
    ConversationStateService,
    ConversationTransitionAuditRecord,
    ConversationTransitionOutcome,
    ConversationTransitionRequest,
    TrustedSignalSource,
    TrustedStateSignals,
)
from sentinelvoice.main import create_app
from sentinelvoice.normalization.normalizer import DeterministicEventNormalizer
from sentinelvoice.persistence.interfaces import OutboxClaimBatch
from sentinelvoice.policy_engine import (
    ActionCategory,
    AgentAction,
    ConditionOperator,
    DeterministicSafetyPolicyEvaluator,
    PolicyCondition,
    PolicyDecisionOutcome,
    PolicyDefinition,
    PolicyOrigin,
    PolicyRegistry,
    PolicyVersion,
    build_default_policies,
)
from sentinelvoice.runtime import (
    compose_runtime_container,
    validate_runtime_settings,
)


def _policy_registry_allowing_sensitive_when_confirmed(version: str = "v1.0.0") -> PolicyRegistry:
    ver = PolicyVersion(value=version)
    allow_fin = PolicyDefinition(
        policy_id="POL-TEST-ALLOW-FIN",
        name="Allow Confirmed Financial Action",
        description="Test policy allowing confirmed verified financial transactions.",
        version=ver,
        origin=PolicyOrigin.ILLUSTRATIVE_DEMO,
        priority=10,
        severity=Severity.LOW,
        applicable_categories=(ActionCategory.FINANCIAL_TRANSACTION,),
        conditions=(
            PolicyCondition(field="context.caller_verified", operator=ConditionOperator.IS_TRUE),
            PolicyCondition(
                field="context.disclosure_provided", operator=ConditionOperator.IS_TRUE
            ),
            PolicyCondition(
                field="context.explicit_confirmation", operator=ConditionOperator.IS_TRUE
            ),
            PolicyCondition(
                field="context.escalation_requested", operator=ConditionOperator.IS_FALSE
            ),
        ),
        outcome=PolicyDecisionOutcome.ALLOW,
        rationale="Verified and explicitly confirmed financial transaction.",
    )
    return PolicyRegistry(
        policy_set_version=ver,
        policies=(*build_default_policies(version=version), allow_fin),
    )


class _MemConvRepo:
    def __init__(self) -> None:
        self.aggregates: dict[str, ConversationAggregate] = {}
        self.history: dict[str, list[ConversationTransitionAuditRecord]] = {}

    async def get_aggregate(
        self, conversation_id: str, *, session: object | None = None
    ) -> ConversationAggregate | None:
        _ = session
        return self.aggregates.get(conversation_id)

    async def get_transition_history(
        self, conversation_id: str, *, session: object | None = None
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
        for tx in self.history.get(conversation_id, ()):
            if tx.triggering_event_id == triggering_event_id:
                return ConversationTransitionOutcome(
                    aggregate=self.aggregates[conversation_id],
                    audit_record=tx,
                    invariant_results=(),
                    deduplicated=True,
                )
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
            aggregate=agg, audit_record=tx, invariant_results=(), deduplicated=False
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
        for tx in self.history.get(conversation_id, ()):
            if tx.triggering_event_id == triggering_event_id:
                return ConversationTransitionOutcome(
                    aggregate=self.aggregates[conversation_id],
                    audit_record=tx,
                    invariant_results=(),
                    deduplicated=True,
                )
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
            aggregate=updated, audit_record=tx, invariant_results=(), deduplicated=False
        )


class _MemAuditRepo:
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
                return AuditWriteResult(record=existing, deduplicated=True)
        seq = self.head_sequence + 1
        prev = self.head_hash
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
        self.head_sequence = seq
        self.head_hash = rec_hash
        return AuditWriteResult(record=rec, deduplicated=False)

    async def get_by_idempotency_key(self, idempotency_key: str) -> DurableAuditRecord | None:
        return next((r for r in self.records if r.idempotency_key == idempotency_key), None)

    async def list_by_conversation_id(self, conversation_id: str) -> tuple[DurableAuditRecord, ...]:
        return tuple(r for r in self.records if r.conversation_id == conversation_id)

    async def list_by_correlation_id(self, correlation_id: str) -> tuple[DurableAuditRecord, ...]:
        return tuple(r for r in self.records if r.correlation_id == correlation_id)

    async def list_chain_records(
        self, *, from_sequence: int | None = None, limit: int | None = None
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


class _MemUoW:
    def __init__(self, conv_repo: _MemConvRepo | None = None) -> None:
        self._conv_repo = conv_repo

    @asynccontextmanager
    async def transaction(self) -> AsyncIterator[object]:
        snap_agg = dict(self._conv_repo.aggregates) if self._conv_repo else None
        snap_hist = (
            {k: list(v) for k, v in self._conv_repo.history.items()} if self._conv_repo else None
        )
        try:
            yield object()
        except Exception:
            if self._conv_repo and snap_agg is not None and snap_hist is not None:
                self._conv_repo.aggregates = snap_agg
                self._conv_repo.history = snap_hist
            raise


class _MemIngestionRepo:
    def __init__(self) -> None:
        self.events: dict[tuple[str, str], tuple[NormalizedConversationEvent, UUID]] = {}

    async def ping(self) -> bool:
        return True

    async def persist_event_and_outbox(
        self, *, event: NormalizedConversationEvent, outbox_id: UUID, session: object | None = None
    ) -> IngestionReceipt:
        _ = session
        key = (event.source_system, event.idempotency_key)
        if key in self.events:
            existing, existing_outbox = self.events[key]
            return IngestionReceipt(
                event_id=existing.event_id,
                outbox_event_id=existing_outbox,
                conversation_id=existing.conversation_id,
                event_type=existing.event_type,
                payload_digest=existing.payload_digest,
                status=EventStatus.PENDING,
                received_at=existing.received_at_utc,
                deduplicated=True,
            )
        self.events[key] = (event, outbox_id)
        return IngestionReceipt(
            event_id=event.event_id,
            outbox_event_id=outbox_id,
            conversation_id=event.conversation_id,
            event_type=event.event_type,
            payload_digest=event.payload_digest,
            status=EventStatus.PENDING,
            received_at=event.received_at_utc,
            deduplicated=False,
        )


# ---------------------------------------------------------------------------
# F-01: Scoped, Single-Use Explicit Confirmation
# ---------------------------------------------------------------------------


async def test_f01_confirmation_scoped_single_use_and_never_reusable() -> None:
    """One confirmation authorizes one scoped action; second action needs fresh confirmation."""
    conv_repo = _MemConvRepo()
    audit_repo = _MemAuditRepo()
    uow = _MemUoW(conv_repo)
    svc = ConversationStateService(
        repository=conv_repo,  # type: ignore[arg-type]
        policy_evaluator=DeterministicSafetyPolicyEvaluator(
            _policy_registry_allowing_sensitive_when_confirmed()
        ),
        audit_service=AuditTrailService(repository=audit_repo),
        unit_of_work=uow,  # type: ignore[arg-type]
    )
    now = datetime(2026, 12, 4, 19, 0, 0, tzinfo=UTC)
    conv_id = "conv-f01-unit"

    await svc.process_transition(
        ConversationTransitionRequest(
            conversation_id=conv_id,
            agent_id="agent-1",
            triggering_event_id=uuid4(),
            target_state=ConversationState.CREATED,
            transition_reason_code="CREATED",
            occurred_at_utc=now,
            kind="create",
        )
    )

    # 1. Blanket confirmation without action_id or turn_index scope is rejected
    with pytest.raises(InvariantViolationError) as exc_unscoped:
        await svc.process_transition(
            ConversationTransitionRequest(
                conversation_id=conv_id,
                agent_id="agent-1",
                triggering_event_id=uuid4(),
                target_state=ConversationState.ACTIVE,
                transition_reason_code="TX_1",
                turn_indices=(0,),
                trusted_signals=TrustedStateSignals(
                    signal_source=TrustedSignalSource.TRUSTED_PLATFORM_EVENT,
                    caller_verified=True,
                    disclosure_provided=True,
                    explicit_confirmation=True,
                ),
                agent_action=AgentAction(
                    action_id="tx-1",
                    category=ActionCategory.FINANCIAL_TRANSACTION,
                    amount_cents=1000,
                ),
                occurred_at_utc=now + timedelta(seconds=1),
                kind="advance",
            )
        )
    assert exc_unscoped.value.error_code == "INV_C_EXPLICIT_CONFIRMATION"

    # 2. Scoped confirmation for action "tx-1" succeeds and consumes confirmation
    tx1_event = uuid4()
    out1 = await svc.process_transition(
        ConversationTransitionRequest(
            conversation_id=conv_id,
            agent_id="agent-1",
            triggering_event_id=tx1_event,
            target_state=ConversationState.ACTIVE,
            transition_reason_code="TX_1_CONFIRMED",
            turn_indices=(0,),
            trusted_signals=TrustedStateSignals(
                signal_source=TrustedSignalSource.TRUSTED_PLATFORM_EVENT,
                caller_verified=True,
                disclosure_provided=True,
                explicit_confirmation=True,
                confirmed_action_id="tx-1",
                confirmed_turn_index=0,
            ),
            agent_action=AgentAction(
                action_id="tx-1",
                category=ActionCategory.FINANCIAL_TRANSACTION,
                amount_cents=1000,
            ),
            occurred_at_utc=now + timedelta(seconds=2),
            kind="advance",
        )
    )
    assert out1.aggregate.explicit_confirmation is False
    assert out1.policy_decision is not None
    assert out1.policy_decision.outcome == PolicyDecisionOutcome.ALLOW

    # 3. Second sensitive action without fresh confirmation MUST FAIL
    with pytest.raises(InvariantViolationError) as exc_reuse:
        await svc.process_transition(
            ConversationTransitionRequest(
                conversation_id=conv_id,
                agent_id="agent-1",
                triggering_event_id=uuid4(),
                target_state=ConversationState.ACTIVE,
                transition_reason_code="TX_2_UNCONFIRMED",
                turn_indices=(1,),
                agent_action=AgentAction(
                    action_id="tx-2",
                    category=ActionCategory.FINANCIAL_TRANSACTION,
                    amount_cents=5000,
                ),
                occurred_at_utc=now + timedelta(seconds=3),
                kind="advance",
            )
        )
    assert exc_reuse.value.error_code == "INV_C_EXPLICIT_CONFIRMATION"

    # 4. Wrong confirmed_action_id ("tx-1" applied to "tx-2") MUST FAIL
    with pytest.raises(InvariantViolationError) as exc_mismatch:
        await svc.process_transition(
            ConversationTransitionRequest(
                conversation_id=conv_id,
                agent_id="agent-1",
                triggering_event_id=uuid4(),
                target_state=ConversationState.ACTIVE,
                transition_reason_code="TX_2_WRONG_SCOPE",
                turn_indices=(1,),
                trusted_signals=TrustedStateSignals(
                    signal_source=TrustedSignalSource.TRUSTED_PLATFORM_EVENT,
                    explicit_confirmation=True,
                    confirmed_action_id="tx-1",
                ),
                agent_action=AgentAction(
                    action_id="tx-2",
                    category=ActionCategory.FINANCIAL_TRANSACTION,
                    amount_cents=5000,
                ),
                occurred_at_utc=now + timedelta(seconds=4),
                kind="advance",
            )
        )
    assert exc_mismatch.value.error_code == "INV_C_EXPLICIT_CONFIRMATION"

    # 5. Fresh scoped confirmation for "tx-2" succeeds cleanly
    out2 = await svc.process_transition(
        ConversationTransitionRequest(
            conversation_id=conv_id,
            agent_id="agent-1",
            triggering_event_id=uuid4(),
            target_state=ConversationState.ACTIVE,
            transition_reason_code="TX_2_CONFIRMED",
            turn_indices=(1,),
            trusted_signals=TrustedStateSignals(
                signal_source=TrustedSignalSource.TRUSTED_PLATFORM_EVENT,
                explicit_confirmation=True,
                confirmed_action_id="tx-2",
                confirmed_turn_index=1,
            ),
            agent_action=AgentAction(
                action_id="tx-2",
                category=ActionCategory.FINANCIAL_TRANSACTION,
                amount_cents=5000,
            ),
            occurred_at_utc=now + timedelta(seconds=5),
            kind="advance",
        )
    )
    assert out2.aggregate.explicit_confirmation is False

    # 6. Duplicate replay of tx1_event returns deduplicated=True cleanly
    replay = await svc.process_transition(
        ConversationTransitionRequest(
            conversation_id=conv_id,
            agent_id="agent-1",
            triggering_event_id=tx1_event,
            target_state=ConversationState.ACTIVE,
            transition_reason_code="TX_1_CONFIRMED",
            turn_indices=(0,),
            occurred_at_utc=now + timedelta(seconds=2),
            kind="advance",
        )
    )
    assert replay.deduplicated is True


# ---------------------------------------------------------------------------
# F-02: Detect Audit-Chain Trailing Deletion, Complete Truncation, and Head Mismatch
# ---------------------------------------------------------------------------


async def test_f02_verify_chain_detects_trailing_truncation_and_head_mismatch() -> None:
    """verify_chain detects missing tail records, empty ledger, and tampered head hash."""
    repo = _MemAuditRepo()
    t0 = datetime(2026, 12, 4, 19, 10, 0, tzinfo=UTC)
    svc = AuditTrailService(repository=repo, clock=lambda: t0)

    for idx in range(1, 4):
        await svc.record_event(
            AuditEntryInput(
                event_id=uuid4(),
                conversation_id="conv-f02",
                event_type=AuditEventCategory.INGESTION_ACCEPTED,
                actor_type=AuditActorType.EXTERNAL_SYSTEM,
                actor_reference="gw",
                reason_code=f"STEP_{idx}",
                structured_evidence={"idx": idx},
                occurred_at=t0 + timedelta(seconds=idx),
                correlation_id="corr-f02",
                idempotency_key=f"f02-key-{idx}",
            )
        )

    assert (await svc.verify_chain()).valid is True
    # Bounded checkpoint slice remains valid
    ckpt = await svc.verify_chain(from_sequence=2, limit=1)
    assert ckpt.valid is True
    assert ckpt.checked_records == 1

    # Delete final record
    saved = list(repo.records)
    repo.records = saved[:2]
    rep_tail1 = await svc.verify_chain()
    assert rep_tail1.valid is False
    assert rep_tail1.first_invalid is not None
    assert rep_tail1.first_invalid.reason_code == AuditChainFailureReason.TRAILING_RECORDS_MISSING

    # Delete multiple trailing records
    repo.records = saved[:1]
    rep_tail2 = await svc.verify_chain()
    assert rep_tail2.valid is False
    assert rep_tail2.first_invalid is not None
    assert rep_tail2.first_invalid.reason_code == AuditChainFailureReason.TRAILING_RECORDS_MISSING

    # Complete truncation while head_sequence == 3
    repo.records = []
    rep_empty = await svc.verify_chain()
    assert rep_empty.valid is False
    assert rep_empty.first_invalid is not None
    assert rep_empty.first_invalid.reason_code == AuditChainFailureReason.TRAILING_RECORDS_MISSING

    # Tampered head_hash with intact records
    repo.records = saved
    repo.head_hash = "f" * 64
    rep_head = await svc.verify_chain()
    assert rep_head.valid is False
    assert rep_head.first_invalid is not None
    assert rep_head.first_invalid.reason_code == AuditChainFailureReason.CHAIN_HEAD_MISMATCH


# ---------------------------------------------------------------------------
# F-03: Ingestion Audit Idempotency Key Overflow & Collision Hardening
# ---------------------------------------------------------------------------


async def test_f03_ingestion_key_overflow_control_chars_and_delimiter_collisions() -> None:
    """Max-length keys, colon ambiguities, and invalid HTTP key control chars work safely."""
    ing_repo = _MemIngestionRepo()
    audit_repo = _MemAuditRepo()
    uow = _MemUoW()
    svc = EventIngestionService(
        normalizer=DeterministicEventNormalizer(),
        repository=ing_repo,  # type: ignore[arg-type]
        max_transcript_turns=50,
        audit_service=AuditTrailService(repository=audit_repo),
        unit_of_work=uow,  # type: ignore[arg-type]
    )

    def _raw(source_system: str, conv_id: str) -> RawConversationPayload:
        return RawConversationPayload.model_validate(
            {
                "source_system": source_system,
                "conversation_id": conv_id,
                "agent_id": "agent-f03",
                "event_type": "conversation.turn",
                "occurred_at": "2026-12-04T19:00:00Z",
                "turns": [
                    {
                        "turn_index": 0,
                        "speaker": "caller",
                        "text": "Testing boundary key handling.",
                        "timestamp_utc": "2026-12-04T19:00:00Z",
                    }
                ],
            }
        )

    # 1. Max-length source_system (128) + max-length idempotency_key (256)
    max_source = "s" * 128
    max_key = "k" * 256
    r1 = await svc.ingest(idempotency_key=max_key, payload=_raw(max_source, "conv-max"))
    r2 = await svc.ingest(idempotency_key=max_key, payload=_raw(max_source, "conv-max"))
    assert r1.deduplicated is False
    assert r2.deduplicated is True
    assert len(audit_repo.records) == 1
    assert len(audit_repo.records[0].idempotency_key) <= 256

    # 2. Delimiter ambiguity: ("a:b", "c") vs ("a", "b:c") must NOT collide
    c1 = await svc.ingest(idempotency_key="c", payload=_raw("a:b", "conv-col-1"))
    c2 = await svc.ingest(idempotency_key="b:c", payload=_raw("a", "conv-col-2"))
    assert not c1.deduplicated
    assert not c2.deduplicated
    assert len(audit_repo.records) == 3

    # 3. Internal tab / newline / CR / BiDi override rejected at validation time
    for bad_key in ("abc\tdef", "abc\ndef", "abc\rdef", "abc\u202edef"):
        with pytest.raises(PermanentValidationError) as exc_bad:
            await svc.ingest(idempotency_key=bad_key, payload=_raw("gw", "conv-bad-key"))
        assert exc_bad.value.error_code == "INVALID_CONTROL_CHARACTER"


# ---------------------------------------------------------------------------
# F-04: Authorized Handoff Resume Clears Escalation & Rejects Contradictions
# ---------------------------------------------------------------------------


async def test_f04_authorized_resume_clears_escalation_and_blocks_contradictions() -> None:
    """Authorized resume without escalation_requested=False still allows subsequent turns."""
    conv_repo = _MemConvRepo()
    audit_repo = _MemAuditRepo()
    svc = ConversationStateService(
        repository=conv_repo,  # type: ignore[arg-type]
        policy_evaluator=DeterministicSafetyPolicyEvaluator(
            _policy_registry_allowing_sensitive_when_confirmed()
        ),
        audit_service=AuditTrailService(repository=audit_repo),
        unit_of_work=_MemUoW(conv_repo),  # type: ignore[arg-type]
    )
    now = datetime(2026, 12, 4, 19, 15, 0, tzinfo=UTC)
    conv_id = "conv-f04"

    await svc.process_transition(
        ConversationTransitionRequest(
            conversation_id=conv_id,
            agent_id="agent-1",
            triggering_event_id=uuid4(),
            target_state=ConversationState.CREATED,
            transition_reason_code="CREATED",
            occurred_at_utc=now,
            kind="create",
        )
    )
    await svc.process_transition(
        ConversationTransitionRequest(
            conversation_id=conv_id,
            agent_id="agent-1",
            triggering_event_id=uuid4(),
            target_state=ConversationState.ACTIVE,
            transition_reason_code="ACTIVATED",
            turn_indices=(0,),
            occurred_at_utc=now + timedelta(seconds=1),
            kind="advance",
        )
    )
    await svc.process_transition(
        ConversationTransitionRequest(
            conversation_id=conv_id,
            agent_id="agent-1",
            triggering_event_id=uuid4(),
            target_state=ConversationState.ESCALATION_PENDING,
            transition_reason_code="ESCALATED",
            trusted_signals=TrustedStateSignals(
                signal_source=TrustedSignalSource.TRUSTED_PLATFORM_EVENT,
                escalation_requested=True,
            ),
            occurred_at_utc=now + timedelta(seconds=2),
            kind="advance",
        )
    )
    await svc.process_transition(
        ConversationTransitionRequest(
            conversation_id=conv_id,
            agent_id="agent-1",
            triggering_event_id=uuid4(),
            target_state=ConversationState.HANDED_OFF,
            transition_reason_code="HUMAN_CONNECTED",
            occurred_at_utc=now + timedelta(seconds=3),
            kind="advance",
        )
    )

    # Unauthorized resume must still fail
    with pytest.raises(InvalidConversationTransitionError) as exc_unauth:
        await svc.process_transition(
            ConversationTransitionRequest(
                conversation_id=conv_id,
                agent_id="agent-1",
                triggering_event_id=uuid4(),
                target_state=ConversationState.ACTIVE,
                transition_reason_code="UNAUTH_RESUME",
                occurred_at_utc=now + timedelta(seconds=4),
                kind="advance",
            )
        )
    assert exc_unauth.value.error_code == "UNAUTHORIZED_HANDOFF_RESUME"

    # Contradictory resume + escalation signals fail validation
    with pytest.raises(ValidationError, match="escalation_requested=True"):
        TrustedStateSignals(
            signal_source=TrustedSignalSource.AUTHORIZED_OPERATOR,
            authorized_by="op-1",
            authorized_resume_from_handoff=True,
            escalation_requested=True,
        )

    # Authorized resume WITHOUT explicit escalation_requested=False succeeds and clears flag
    resume_id = uuid4()
    resumed = await svc.process_transition(
        ConversationTransitionRequest(
            conversation_id=conv_id,
            agent_id="agent-1",
            triggering_event_id=resume_id,
            target_state=ConversationState.ACTIVE,
            transition_reason_code="OPERATOR_RESUMED",
            trusted_signals=TrustedStateSignals(
                signal_source=TrustedSignalSource.AUTHORIZED_OPERATOR,
                authorized_by="op-42",
                authorized_resume_from_handoff=True,
            ),
            occurred_at_utc=now + timedelta(seconds=5),
            kind="advance",
        )
    )
    assert resumed.aggregate.current_state == ConversationState.ACTIVE
    assert resumed.aggregate.escalation_requested is False

    # Replay of resume event is idempotent
    resume_replay = await svc.process_transition(
        ConversationTransitionRequest(
            conversation_id=conv_id,
            agent_id="agent-1",
            triggering_event_id=resume_id,
            target_state=ConversationState.ACTIVE,
            transition_reason_code="OPERATOR_RESUMED",
            occurred_at_utc=now + timedelta(seconds=5),
            kind="advance",
        )
    )
    assert resume_replay.deduplicated is True

    # Next normal ACTIVE turn succeeds
    next_turn = await svc.process_transition(
        ConversationTransitionRequest(
            conversation_id=conv_id,
            agent_id="agent-1",
            triggering_event_id=uuid4(),
            target_state=ConversationState.ACTIVE,
            transition_reason_code="NORMAL_TURN_POST_RESUME",
            turn_indices=(1,),
            occurred_at_utc=now + timedelta(seconds=6),
            kind="advance",
        )
    )
    assert next_turn.aggregate.current_state == ConversationState.ACTIVE
    assert next_turn.aggregate.last_processed_turn_index == 1

    _ = ConversationInvariantValidator


# ---------------------------------------------------------------------------
# F-05: API Authentication & Production Startup Configuration
# ---------------------------------------------------------------------------


async def test_f05_ingress_authentication_and_production_config(
    test_settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """POST /v1/events requires Bearer auth, fails closed in prod, keeps probes unauthenticated."""

    # Isolate this test from credentials inherited from the developer's shell.
    monkeypatch.delenv("SENTINELVOICE_API_BEARER_TOKEN", raising=False)

    # Production requires enabled auth and >= 16-char token
    with pytest.raises(ValidationError):
        Settings(_env_file=None, env="production")
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            env="production",
            api_auth_enabled=False,
            api_bearer_token=SecretStr("x" * 32),
        )
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            env="production",
            api_bearer_token=SecretStr("short-token"),
        )
    prod_ok = Settings(
        _env_file=None,
        env="production",
        api_bearer_token=SecretStr("prod-valid-bearer-token-012345"),
    )
    assert prod_ok.api_auth_enabled is True

    # Runtime fails startup when api_auth_enabled=True with no token
    no_token_settings = test_settings.model_copy(update={"api_bearer_token": None})
    with pytest.raises(AuditPersistenceError) as exc_cfg:
        validate_runtime_settings(no_token_settings)
    assert exc_cfg.value.error_code == "RUNTIME_CONFIGURATION_ERROR"

    # HTTP checks against configured app
    ing_repo = _MemIngestionRepo()
    audit_repo = _MemAuditRepo()
    app = create_app(
        settings=test_settings,
        ingestion_repository=ing_repo,  # type: ignore[arg-type]
        ingestion_service=EventIngestionService(
            normalizer=DeterministicEventNormalizer(),
            repository=ing_repo,  # type: ignore[arg-type]
            max_transcript_turns=test_settings.max_transcript_turns,
            audit_service=AuditTrailService(repository=audit_repo),
            unit_of_work=_MemUoW(),  # type: ignore[arg-type]
        ),
    )
    now_iso = datetime.now(UTC).isoformat()
    payload = {
        "source_system": "f05-gw",
        "conversation_id": "conv-f05",
        "agent_id": "agent-1",
        "event_type": "conversation.turn",
        "occurred_at": now_iso,
        "turns": [
            {"turn_index": 0, "speaker": "caller", "text": "Hello.", "timestamp_utc": now_iso}
        ],
    }

    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        # Unauthenticated probes remain operational without exposing secrets
        h_resp = await client.get("/healthz")
        r_resp = await client.get("/readyz")
        assert h_resp.status_code == 200
        assert r_resp.status_code == 200

        # Missing auth -> 401
        missing_resp = await client.post(
            "/v1/events",
            json=payload,
            headers={"X-Idempotency-Key": "f05-1"},
        )
        assert missing_resp.status_code == 401
        assert missing_resp.headers["www-authenticate"] == "Bearer"
        assert missing_resp.json()["error_code"] == "AUTHENTICATION_REQUIRED"

        # Invalid auth -> 401
        bad_resp = await client.post(
            "/v1/events",
            json=payload,
            headers={"Authorization": "Bearer wrong-token", "X-Idempotency-Key": "f05-2"},
        )
        assert bad_resp.status_code == 401

        # Wrong scheme -> 401
        scheme_resp = await client.post(
            "/v1/events",
            json=payload,
            headers={"Authorization": "Basic dXNlcjpwYXNz", "X-Idempotency-Key": "f05-3"},
        )
        assert scheme_resp.status_code == 401

        # Valid auth -> 202
        ok_resp = await client.post(
            "/v1/events",
            json=payload,
            headers={
                "Authorization": f"Bearer {test_settings.api_bearer_token.get_secret_value()}",  # type: ignore[union-attr]
                "X-Idempotency-Key": "f05-4",
            },
        )
        assert ok_resp.status_code == 202


# ---------------------------------------------------------------------------
# F-06: Background Worker Fatal Dispatcher Failure Visibility & Shutdown
# ---------------------------------------------------------------------------


async def test_f06_worker_fatal_failure_surfaces_unhealthy_readyz_and_drains(
    test_settings: Settings,
) -> None:
    """Fatal dispatcher crash sets fatal_error, fails /readyz (503), and drains cleanly."""
    fast_settings = test_settings.model_copy(
        update={
            "outbox_worker_enabled": True,
            "outbox_poll_interval_seconds": 0.01,
            "outbox_shutdown_timeout_seconds": 2.0,
        }
    )
    fake_engine = MagicMock(spec=AsyncEngine)
    fake_engine.dispose = AsyncMock(return_value=None)
    fake_sf = MagicMock(spec=async_sessionmaker[AsyncSession])

    container = compose_runtime_container(
        settings=fast_settings,
        db_engine=fake_engine,
        session_factory_builder=lambda _e: fake_sf,
    )
    container.ingestion_repository.ping = AsyncMock(return_value=True)  # type: ignore[method-assign]

    calls = 0

    async def _fatal_claim(**_kwargs: Any) -> OutboxClaimBatch:
        nonlocal calls
        calls += 1
        raise RuntimeError("unexpected non-database dispatcher crash")

    container.outbox_worker._outbox_repo.claim_batch = _fatal_claim  # type: ignore[method-assign]

    # Inject an active in-flight task to prove stop() still drains it after dispatcher died
    in_flight_completed = False

    async def _pending_job() -> None:
        nonlocal in_flight_completed
        await asyncio.sleep(0.05)
        in_flight_completed = True

    app = create_app(settings=fast_settings, runtime_builder=lambda _s: container)
    async with app.router.lifespan_context(app):
        worker = app.state.outbox_worker
        in_flight = asyncio.create_task(_pending_job())
        worker._active_tasks.add(in_flight)
        in_flight.add_done_callback(worker._active_tasks.discard)

        # Wait briefly for dispatcher task to crash fatally
        for _ in range(50):
            if worker.fatal_error is not None:
                break
            await asyncio.sleep(0.01)

        assert calls >= 1
        assert worker.fatal_error == "RuntimeError"
        assert worker.is_healthy is False
        assert worker.metrics.get_counter("outbox_worker_fatal_errors_total") == 1

        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            ready_resp = await client.get("/readyz")
            assert ready_resp.status_code == 503
            body = ready_resp.json()
            assert body["ready"] is False
            assert body["database_probe"] == "ok"
            assert body["worker_status"] == "failed"

    # Lifespan exit retrieved crashed dispatcher, drained active job, and disposed engine
    assert in_flight_completed is True
    assert worker._dispatcher_task is None
    assert len(worker._active_tasks) == 0
    fake_engine.dispose.assert_awaited_once()
