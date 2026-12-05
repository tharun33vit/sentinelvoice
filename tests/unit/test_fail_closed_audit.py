"""Unit tests for Stage R2 fail-closed audit enforcement and operational policy."""

from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

import pytest

from sentinelvoice.audit import (
    GENESIS_HASH,
    AuditActorType,
    AuditChainVerificationReport,
    AuditEventCategory,
    AuditTrailService,
    AuditWriteResult,
    DurableAuditRecord,
    compute_audit_record_hash,
)
from sentinelvoice.domain.errors import (
    AuditConflictError,
    AuditPersistenceError,
    ConversationNotFoundError,
    DatabaseUnavailableError,
    IdempotencyConflictError,
    InvariantViolationError,
    PermanentHandlerError,
    RetryableHandlerError,
    StateVersionConflictError,
)
from sentinelvoice.domain.models import EventStatus, EventType, OutboxRecord, OutboxStatus, Severity
from sentinelvoice.ingestion.interfaces import IngestionReceipt, RawConversationPayload
from sentinelvoice.ingestion.service import EventIngestionService
from sentinelvoice.invariant_engine import (
    ConversationAggregate,
    ConversationOutboxHandler,
    ConversationState,
    ConversationStateService,
    ConversationTransitionAuditRecord,
    ConversationTransitionOutcome,
    ConversationTransitionRequest,
    TrustedSignalSource,
    TrustedStateSignals,
)
from sentinelvoice.normalization.normalizer import DeterministicEventNormalizer
from sentinelvoice.observability.metrics import InMemoryMetricsRecorder
from sentinelvoice.persistence.interfaces import OutboxClaimBatch
from sentinelvoice.policy_engine import (
    ActionCategory,
    AgentAction,
    DeterministicSafetyPolicyEvaluator,
    build_default_policy_registry,
)
from sentinelvoice.processing.worker import OutboxWorker, OutboxWorkerConfig


class _InMemoryAuditRepo:
    def __init__(self) -> None:
        self.records: list[DurableAuditRecord] = []
        self.fail_with: Exception | None = None
        self.fail_on_category: AuditEventCategory | None = None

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
        if self.fail_with is not None and (
            self.fail_on_category is None or self.fail_on_category == event_type
        ):
            raise self.fail_with

        for existing in self.records:
            if existing.idempotency_key == idempotency_key:
                return AuditWriteResult(record=existing, deduplicated=True)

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

    async def get_by_idempotency_key(self, idempotency_key: str) -> DurableAuditRecord | None:
        return next((r for r in self.records if r.idempotency_key == idempotency_key), None)

    async def list_by_conversation_id(self, conversation_id: str) -> tuple[DurableAuditRecord, ...]:
        return tuple(r for r in self.records if r.conversation_id == conversation_id)

    async def list_by_correlation_id(self, correlation_id: str) -> tuple[DurableAuditRecord, ...]:
        return tuple(r for r in self.records if r.correlation_id == correlation_id)

    async def list_chain_records(
        self, *, from_sequence: int | None = None, limit: int | None = None
    ) -> tuple[DurableAuditRecord, ...]:
        _ = (from_sequence, limit)
        return tuple(self.records)

    async def get_record_hash_by_sequence(self, chain_sequence: int) -> str | None:
        return next(
            (r.record_hash for r in self.records if r.chain_sequence == chain_sequence), None
        )


class _SpyUoW:
    """In-memory UnitOfWork spy verifying rollback vs commit semantics."""

    def __init__(self, *, conv_repo: "_TransactionalMemoryConvRepo | None" = None) -> None:
        self.commits = 0
        self.rollbacks = 0
        self._conv_repo = conv_repo

    @asynccontextmanager
    async def transaction(self) -> Any:
        snapshot_aggs = dict(self._conv_repo.aggregates) if self._conv_repo else None
        snapshot_hist = (
            {k: list(v) for k, v in self._conv_repo.history.items()} if self._conv_repo else None
        )
        try:
            yield object()
            self.commits += 1
        except Exception:
            self.rollbacks += 1
            if self._conv_repo and snapshot_aggs is not None and snapshot_hist is not None:
                self._conv_repo.aggregates = snapshot_aggs
                self._conv_repo.history = snapshot_hist
            raise


class _TransactionalMemoryIngestionRepo:
    def __init__(self) -> None:
        self.events: dict[tuple[str, str], tuple[Any, UUID]] = {}

    async def ping(self) -> bool:
        return True

    async def persist_event_and_outbox(
        self, *, event: Any, outbox_id: UUID, session: object | None = None
    ) -> IngestionReceipt:
        _ = session
        key = (event.source_system, event.idempotency_key)
        if key in self.events:
            existing, existing_outbox = self.events[key]
            if existing.payload_digest != event.payload_digest:
                raise IdempotencyConflictError()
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


class _TransactionalMemoryConvRepo:
    def __init__(self) -> None:
        self.aggregates: dict[str, ConversationAggregate] = {}
        self.history: dict[str, list[ConversationTransitionAuditRecord]] = {}

    async def get_aggregate(self, conversation_id: str) -> ConversationAggregate | None:
        return self.aggregates.get(conversation_id)

    async def get_transition_history(
        self, conversation_id: str
    ) -> tuple[ConversationTransitionAuditRecord, ...]:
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
        agg = self.aggregates[conversation_id]
        if agg.state_version != expected_state_version:
            raise StateVersionConflictError()
        updated = agg.model_copy(
            update={
                "current_state": new_state,
                "state_version": expected_state_version + 1,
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


def _sample_payload() -> RawConversationPayload:
    return RawConversationPayload.model_validate(
        {
            "source_system": "voice-gw",
            "conversation_id": "conv-fc-1",
            "agent_id": "agent-fc-1",
            "event_type": "conversation.started",
            "occurred_at": "2026-12-04T18:00:00Z",
            "turns": [
                {
                    "turn_index": 0,
                    "speaker": "caller",
                    "text": "Hello",
                    "timestamp_utc": "2026-12-04T18:00:00Z",
                }
            ],
        }
    )


@pytest.mark.unit
async def test_missing_audit_service_fails_closed_for_safety_critical_operations() -> None:
    """Missing audit_service blocks both EventIngestionService and ConversationStateService."""
    ing_repo = _TransactionalMemoryIngestionRepo()
    ing_service = EventIngestionService(
        normalizer=DeterministicEventNormalizer(),
        repository=ing_repo,
        max_transcript_turns=10,
        audit_service=None,
        unit_of_work=_SpyUoW(),
    )
    with pytest.raises(AuditPersistenceError, match="Audit service is required") as exc_ing:
        await ing_service.ingest(idempotency_key="no-audit-1", payload=_sample_payload())
    assert exc_ing.value.error_code == "AUDIT_SERVICE_NOT_CONFIGURED"
    assert ing_repo.events == {}

    conv_repo = _TransactionalMemoryConvRepo()
    conv_service = ConversationStateService(
        repository=conv_repo,
        policy_evaluator=DeterministicSafetyPolicyEvaluator(
            build_default_policy_registry("v1.0.0")
        ),
        audit_service=None,
        unit_of_work=_SpyUoW(conv_repo=conv_repo),
    )
    with pytest.raises(AuditPersistenceError) as exc_conv:
        await conv_service.process_transition(
            ConversationTransitionRequest(
                conversation_id="conv-no-audit",
                agent_id="agent-1",
                triggering_event_id=uuid4(),
                target_state=ConversationState.CREATED,
                transition_reason_code="CREATED",
                occurred_at_utc=datetime(2026, 12, 4, 18, 0, 0, tzinfo=UTC),
                kind="create",
            )
        )
    assert exc_conv.value.error_code == "AUDIT_SERVICE_NOT_CONFIGURED"
    assert conv_repo.aggregates == {}


@pytest.mark.unit
async def test_missing_unit_of_work_fails_closed_for_ingestion_create_and_advance() -> None:
    """Missing unit_of_work fails before repository persistence across all safety paths."""
    audit_repo = _InMemoryAuditRepo()
    audit_service = AuditTrailService(repository=audit_repo)
    ing_repo = _TransactionalMemoryIngestionRepo()
    ing_service = EventIngestionService(
        normalizer=DeterministicEventNormalizer(),
        repository=ing_repo,
        max_transcript_turns=10,
        audit_service=audit_service,
        unit_of_work=None,
    )
    with pytest.raises(AuditPersistenceError) as exc_ing:
        await ing_service.ingest(idempotency_key="no-uow-1", payload=_sample_payload())
    assert exc_ing.value.error_code == "UNIT_OF_WORK_NOT_CONFIGURED"
    assert ing_repo.events == {}
    assert audit_repo.records == []

    # Create without UoW must fail before writing aggregate or audit
    conv_repo = _TransactionalMemoryConvRepo()
    now = datetime(2026, 12, 4, 18, 30, 0, tzinfo=UTC)
    conv_no_uow = ConversationStateService(
        repository=conv_repo,
        policy_evaluator=DeterministicSafetyPolicyEvaluator(
            build_default_policy_registry("v1.0.0")
        ),
        audit_service=audit_service,
        unit_of_work=None,
    )
    with pytest.raises(AuditPersistenceError) as exc_create:
        await conv_no_uow.process_transition(
            ConversationTransitionRequest(
                conversation_id="conv-no-uow",
                agent_id="agent-1",
                triggering_event_id=uuid4(),
                target_state=ConversationState.CREATED,
                transition_reason_code="CREATED",
                occurred_at_utc=now,
                kind="create",
            )
        )
    assert exc_create.value.error_code == "UNIT_OF_WORK_NOT_CONFIGURED"
    assert conv_repo.aggregates == {}
    assert audit_repo.records == []

    # Seed valid conversation with UoW, then attempt advance without UoW
    conv_with_uow = ConversationStateService(
        repository=conv_repo,
        policy_evaluator=DeterministicSafetyPolicyEvaluator(
            build_default_policy_registry("v1.0.0")
        ),
        audit_service=audit_service,
        unit_of_work=_SpyUoW(conv_repo=conv_repo),
    )
    await conv_with_uow.process_transition(
        ConversationTransitionRequest(
            conversation_id="conv-no-uow",
            agent_id="agent-1",
            triggering_event_id=uuid4(),
            target_state=ConversationState.CREATED,
            transition_reason_code="CREATED",
            occurred_at_utc=now,
            kind="create",
        )
    )
    assert len(audit_repo.records) == 1

    with pytest.raises(AuditPersistenceError) as exc_adv:
        await conv_no_uow.process_transition(
            ConversationTransitionRequest(
                conversation_id="conv-no-uow",
                agent_id="agent-1",
                triggering_event_id=uuid4(),
                target_state=ConversationState.ACTIVE,
                transition_reason_code="ACTIVATED",
                turn_indices=(0,),
                trusted_signals=TrustedStateSignals(
                    signal_source=TrustedSignalSource.TRUSTED_PLATFORM_EVENT,
                    caller_verified=True,
                    disclosure_provided=True,
                ),
                agent_action=AgentAction(
                    action_id="q-no-uow",
                    category=ActionCategory.INFORMATIONAL_QUERY,
                ),
                occurred_at_utc=now,
                kind="advance",
            )
        )
    assert exc_adv.value.error_code == "UNIT_OF_WORK_NOT_CONFIGURED"
    assert conv_repo.aggregates["conv-no-uow"].current_state == ConversationState.CREATED
    assert conv_repo.aggregates["conv-no-uow"].state_version == 1
    assert len(audit_repo.records) == 1


@pytest.mark.unit
async def test_action_allowed_audit_failure_rolls_back_and_propagates_typed_error() -> None:
    """ACTION_ALLOWED audit failures abort transaction cleanly without committing transition."""
    conv_repo = _TransactionalMemoryConvRepo()
    uow = _SpyUoW(conv_repo=conv_repo)
    audit_repo = _InMemoryAuditRepo()
    audit_service = AuditTrailService(repository=audit_repo)
    service = ConversationStateService(
        repository=conv_repo,
        policy_evaluator=DeterministicSafetyPolicyEvaluator(
            build_default_policy_registry("v1.0.0")
        ),
        audit_service=audit_service,
        unit_of_work=uow,
    )
    now = datetime(2026, 12, 4, 18, 5, 0, tzinfo=UTC)

    await service.process_transition(
        ConversationTransitionRequest(
            conversation_id="conv-allow-fail",
            agent_id="agent-1",
            triggering_event_id=uuid4(),
            target_state=ConversationState.CREATED,
            transition_reason_code="CREATED",
            occurred_at_utc=now,
            kind="create",
        )
    )
    assert len(audit_repo.records) == 1
    assert audit_repo.records[0].event_type == AuditEventCategory.CONVERSATION_STATE_CHANGED

    # Inject DB failure specifically on ACTION_ALLOWED
    audit_repo.fail_with = DatabaseUnavailableError()
    audit_repo.fail_on_category = AuditEventCategory.ACTION_ALLOWED

    with pytest.raises(DatabaseUnavailableError):
        await service.process_transition(
            ConversationTransitionRequest(
                conversation_id="conv-allow-fail",
                agent_id="agent-1",
                triggering_event_id=uuid4(),
                target_state=ConversationState.ACTIVE,
                transition_reason_code="VERIFIED_TRANSFER",
                turn_indices=(0,),
                trusted_signals=TrustedStateSignals(
                    signal_source=TrustedSignalSource.TRUSTED_PLATFORM_EVENT,
                    caller_verified=True,
                    disclosure_provided=True,
                    explicit_confirmation=True,
                ),
                agent_action=AgentAction(
                    action_id="q-allow-1",
                    category=ActionCategory.INFORMATIONAL_QUERY,
                ),
                occurred_at_utc=now,
                kind="advance",
            )
        )

    assert uow.rollbacks == 1
    agg = await service.get_conversation("conv-allow-fail")
    assert agg is not None
    assert agg.current_state == ConversationState.CREATED
    assert agg.state_version == 1

    # Unexpected non-domain error is wrapped in AuditPersistenceError (never raw Exception leak)
    audit_repo.fail_with = RuntimeError("internal sensitive stack detail")
    with pytest.raises(AuditPersistenceError, match="RuntimeError"):
        await service.process_transition(
            ConversationTransitionRequest(
                conversation_id="conv-allow-fail",
                agent_id="agent-1",
                triggering_event_id=uuid4(),
                target_state=ConversationState.ACTIVE,
                transition_reason_code="VERIFIED_TRANSFER",
                turn_indices=(0,),
                trusted_signals=TrustedStateSignals(
                    signal_source=TrustedSignalSource.TRUSTED_PLATFORM_EVENT,
                    caller_verified=True,
                    disclosure_provided=True,
                    explicit_confirmation=True,
                ),
                agent_action=AgentAction(
                    action_id="q-allow-1",
                    category=ActionCategory.INFORMATIONAL_QUERY,
                ),
                occurred_at_utc=now,
                kind="advance",
            )
        )
    assert uow.rollbacks == 2


@pytest.mark.unit
async def test_blocked_operation_persists_policy_and_invariant_audits_or_fails_closed() -> None:
    """Blocked decisions persist violation audits first, and fail closed if audit write fails."""
    conv_repo = _TransactionalMemoryConvRepo()
    uow = _SpyUoW(conv_repo=conv_repo)
    audit_repo = _InMemoryAuditRepo()
    service = ConversationStateService(
        repository=conv_repo,
        policy_evaluator=DeterministicSafetyPolicyEvaluator(
            build_default_policy_registry("v1.0.0")
        ),
        audit_service=AuditTrailService(repository=audit_repo),
        unit_of_work=uow,
    )
    now = datetime(2026, 12, 4, 18, 10, 0, tzinfo=UTC)

    await service.process_transition(
        ConversationTransitionRequest(
            conversation_id="conv-block-1",
            agent_id="agent-1",
            triggering_event_id=uuid4(),
            target_state=ConversationState.CREATED,
            transition_reason_code="CREATED",
            occurred_at_utc=now,
            kind="create",
        )
    )

    # Policy BLOCK decision passes invariants and commits POLICY_EVALUATED + ACTION_BLOCKED
    from sentinelvoice.policy_engine import (
        ConditionOperator,
        PolicyCondition,
        PolicyDecisionOutcome,
        PolicyDefinition,
        PolicyOrigin,
        PolicyRegistry,
        PolicyVersion,
    )

    block_rule = PolicyDefinition(
        policy_id="POL-BLOCK-TEST",
        name="Block Test Policy",
        description="Deterministic policy block test.",
        version=PolicyVersion(value="v1.0.0"),
        origin=PolicyOrigin.ILLUSTRATIVE_DEMO,
        priority=100,
        severity=Severity.HIGH,
        applicable_categories=(ActionCategory.INFORMATIONAL_QUERY,),
        conditions=(
            PolicyCondition(
                field="action.category",
                operator=ConditionOperator.EQUALS,
                expected="informational_query",
            ),
        ),
        outcome=PolicyDecisionOutcome.BLOCK,
        rationale="Blocked by test rule.",
    )
    blocking_service = ConversationStateService(
        repository=conv_repo,
        policy_evaluator=DeterministicSafetyPolicyEvaluator(
            PolicyRegistry(policy_set_version="v1.0.0", policies=(block_rule,))
        ),
        audit_service=AuditTrailService(repository=audit_repo),
        unit_of_work=uow,
    )
    with pytest.raises(InvariantViolationError) as exc_policy_block:
        await blocking_service.process_transition(
            ConversationTransitionRequest(
                conversation_id="conv-block-1",
                agent_id="agent-1",
                triggering_event_id=uuid4(),
                target_state=ConversationState.ACTIVE,
                transition_reason_code="QUERY_BLOCKED",
                turn_indices=(0,),
                trusted_signals=TrustedStateSignals(
                    signal_source=TrustedSignalSource.TRUSTED_PLATFORM_EVENT,
                    caller_verified=True,
                    disclosure_provided=True,
                ),
                agent_action=AgentAction(
                    action_id="q-blk",
                    category=ActionCategory.INFORMATIONAL_QUERY,
                ),
                occurred_at_utc=now,
                kind="advance",
            )
        )
    assert exc_policy_block.value.error_code == "POLICY_BLOCKED"
    assert [r.event_type for r in audit_repo.records[-2:]] == [
        AuditEventCategory.POLICY_EVALUATED,
        AuditEventCategory.ACTION_BLOCKED,
    ]
    assert conv_repo.aggregates["conv-block-1"].current_state == ConversationState.CREATED

    # Now fail on INVARIANT_VIOLATION audit write -> must NOT mask audit error!
    audit_repo.fail_with = DatabaseUnavailableError()
    audit_repo.fail_on_category = AuditEventCategory.INVARIANT_VIOLATION
    with pytest.raises(DatabaseUnavailableError):
        await service.process_transition(
            ConversationTransitionRequest(
                conversation_id="conv-block-1",
                agent_id="agent-1",
                triggering_event_id=uuid4(),
                target_state=ConversationState.COMPLETED,  # CREATED -> COMPLETED invalid
                transition_reason_code="INVALID_JUMP",
                occurred_at_utc=now,
                kind="advance",
            )
        )


@pytest.mark.unit
async def test_duplicate_ingestion_does_not_duplicate_acceptance_audit_and_best_effort_policy() -> (
    None
):
    """Duplicate ingestion omits second INGESTION_ACCEPTED; OUTBOX_RETRY failure is best-effort."""
    ing_repo = _TransactionalMemoryIngestionRepo()
    audit_repo = _InMemoryAuditRepo()
    audit_service = AuditTrailService(repository=audit_repo)
    ing_service = EventIngestionService(
        normalizer=DeterministicEventNormalizer(),
        repository=ing_repo,
        max_transcript_turns=10,
        audit_service=audit_service,
        unit_of_work=_SpyUoW(),
    )
    payload = _sample_payload()
    r1 = await ing_service.ingest(idempotency_key="dup-ingest-1", payload=payload)
    r2 = await ing_service.ingest(idempotency_key="dup-ingest-1", payload=payload)
    assert not r1.deduplicated
    assert r2.deduplicated
    assert [r.event_type for r in audit_repo.records] == [AuditEventCategory.INGESTION_ACCEPTED]

    # Best-effort rejection audit failure never masks IdempotencyConflictError
    audit_repo.fail_with = DatabaseUnavailableError()
    audit_repo.fail_on_category = AuditEventCategory.INGESTION_REJECTED
    altered = RawConversationPayload.model_validate(
        {**payload.model_dump(mode="json"), "agent_id": "different-agent"}
    )
    with pytest.raises(IdempotencyConflictError):
        await ing_service.ingest(idempotency_key="dup-ingest-1", payload=altered)

    # OutboxWorker operational audit failure logs/metrics without crashing worker
    class _SingleRetryOutboxRepo:
        def __init__(self, rec: OutboxRecord) -> None:
            self.rec = rec
            self.claimed = False
            self.retried = False

        async def claim_batch(
            self,
            *,
            limit: int,
            now_utc: datetime,
            lease_duration_seconds: float = 30.0,
            max_lease_reclaims: int = 3,
        ) -> OutboxClaimBatch:
            _ = (limit, now_utc, lease_duration_seconds, max_lease_reclaims)
            if self.claimed:
                return OutboxClaimBatch(records=(), reclaimed_count=0, dead_lettered_count=0)
            self.claimed = True
            leased = self.rec.model_copy(
                update={"status": OutboxStatus.PROCESSING, "lease_token": uuid4()}
            )
            return OutboxClaimBatch(records=(leased,), reclaimed_count=0, dead_lettered_count=0)

        async def claim_pending_events(self, **kwargs: Any) -> tuple[OutboxRecord, ...]:
            _ = kwargs
            return ()

        async def renew_lease(self, **kwargs: Any) -> datetime:
            _ = kwargs
            return datetime(2026, 12, 4, 18, 20, 0, tzinfo=UTC)

        async def mark_completed(self, **kwargs: Any) -> None:
            _ = kwargs

        async def mark_retry_or_dead_letter(self, **kwargs: Any) -> OutboxStatus:
            _ = kwargs
            self.retried = True
            return OutboxStatus.RETRYING

        async def get_by_ingestion_event_id(self, ingestion_event_id: UUID) -> OutboxRecord | None:
            _ = ingestion_event_id
            return None

    class _RetryHandler:
        async def handle(self, event: OutboxRecord) -> None:
            _ = event
            raise RetryableHandlerError("transient")

    now = datetime(2026, 12, 4, 18, 15, 0, tzinfo=UTC)
    rec = OutboxRecord(
        id=uuid4(),
        ingestion_event_id=uuid4(),
        event_type=EventType.CONVERSATION_STARTED,
        payload={"conversation_id": "conv-op"},
        status=OutboxStatus.PENDING,
        attempt_count=0,
        next_attempt_at=now,
        created_at=now,
    )
    outbox_repo = _SingleRetryOutboxRepo(rec)
    audit_repo.fail_with = DatabaseUnavailableError()
    audit_repo.fail_on_category = AuditEventCategory.OUTBOX_RETRY
    metrics = InMemoryMetricsRecorder()
    worker = OutboxWorker(
        outbox_repository=outbox_repo,
        handler=_RetryHandler(),
        config=OutboxWorkerConfig(batch_size=1, poll_interval_seconds=0.05),
        metrics=metrics,
        clock=lambda: now,
        audit_service=audit_service,
    )
    await worker.run_once_and_drain()
    assert outbox_repo.retried is True
    assert (
        metrics.get_counter(
            "outbox_operational_audit_failed_total",
            labels={"category": "OUTBOX_RETRY", "error_code": "DATABASE_UNAVAILABLE"},
        )
        == 1
    )

    class _InMemoryReceiptRepo:
        async def record_receipt_idempotent(
            self,
            *,
            ingestion_event_id: UUID,
            outbox_event_id: UUID,
            handler_name: str,
            processed_at: datetime,
            session: object | None = None,
        ) -> bool:
            _ = (ingestion_event_id, outbox_event_id, handler_name, processed_at, session)
            return True

    # Handler mapping distinguishes AuditPersistenceError (retryable) vs AuditConflictError (perm)
    class _AuditFailStateSvc:
        async def get_conversation(self, cid: str, *, session: object | None = None) -> None:
            _ = (cid, session)
            return None

        async def get_history(self, cid: str, *, session: object | None = None) -> tuple[()]:
            _ = (cid, session)
            return ()

        async def process_transition(
            self, req: ConversationTransitionRequest, *, session: object | None = None
        ) -> Any:
            _ = (req, session)
            raise AuditPersistenceError("db down")

    valid_payload = {
        "event_id": str(rec.ingestion_event_id),
        "source_system": "gw",
        "idempotency_key": "k",
        "conversation_id": "c",
        "agent_id": "a",
        "event_type": "conversation.started",
        "occurred_at_utc": now.isoformat(),
        "received_at_utc": now.isoformat(),
        "payload_digest": "a" * 64,
        "turns": [
            {
                "turn_index": 0,
                "speaker": "caller",
                "text": "hi",
                "original_text": "hi",
                "timestamp_utc": now.isoformat(),
            }
        ],
    }

    handler_retry = ConversationOutboxHandler(
        _AuditFailStateSvc(),  # type: ignore[arg-type]
        receipt_repository=_InMemoryReceiptRepo(),  # type: ignore[arg-type]
        unit_of_work=_SpyUoW(),  # type: ignore[arg-type]
    )
    with pytest.raises(RetryableHandlerError):
        await handler_retry.handle(rec.model_copy(update={"payload": valid_payload}))

    class _AuditConflictStateSvc(_AuditFailStateSvc):
        async def process_transition(
            self, req: ConversationTransitionRequest, *, session: object | None = None
        ) -> Any:
            _ = (req, session)
            raise AuditConflictError()

    handler_perm = ConversationOutboxHandler(
        _AuditConflictStateSvc(),  # type: ignore[arg-type]
        receipt_repository=_InMemoryReceiptRepo(),  # type: ignore[arg-type]
        unit_of_work=_SpyUoW(),  # type: ignore[arg-type]
    )
    with pytest.raises(PermanentHandlerError):
        await handler_perm.handle(rec.model_copy(update={"payload": valid_payload}))

    _ = (AuditChainVerificationReport, ConversationNotFoundError)
