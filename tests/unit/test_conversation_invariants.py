"""Deterministic unit tests for conversation state machine and Safety Invariants A-G."""

from datetime import UTC, datetime
from uuid import UUID, uuid4

import pytest

from sentinelvoice.domain.errors import (
    ConversationNotFoundError,
    InvalidConversationTransitionError,
    InvariantViolationError,
    StateVersionConflictError,
    TurnOrderingError,
)
from sentinelvoice.domain.models import Severity
from sentinelvoice.invariant_engine import (
    ALLOWED_STATE_TRANSITIONS,
    ConversationAggregate,
    ConversationInvariantValidator,
    ConversationState,
    ConversationStateService,
    ConversationTransitionAuditRecord,
    ConversationTransitionOutcome,
    ConversationTransitionRequest,
    TrustedSignalSource,
    TrustedStateSignals,
    validate_state_transition,
    validate_turn_sequence,
)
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
    build_default_policy_registry,
)


def _make_aggregate(
    *,
    state: ConversationState = ConversationState.ACTIVE,
    version: int = 2,
    last_turn: int | None = 0,
    caller_verified: bool = True,
    disclosure_provided: bool = True,
    explicit_confirmation: bool = True,
    escalation_requested: bool = False,
) -> ConversationAggregate:
    now = datetime(2026, 12, 4, 10, 0, 0, tzinfo=UTC)
    return ConversationAggregate(
        conversation_id="conv-unit-1",
        agent_id="agent-unit-1",
        current_state=state,
        state_version=version,
        last_processed_turn_index=last_turn,
        caller_verified=caller_verified,
        disclosure_provided=disclosure_provided,
        explicit_confirmation=explicit_confirmation,
        escalation_requested=escalation_requested,
        created_at=now,
        updated_at=now,
    )


class _InMemoryConversationRepo:
    """Unit-test-only repository double for ConversationStateService."""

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
        if conversation_id in self.aggregates:
            for tx in self.history[conversation_id]:
                if tx.triggering_event_id == triggering_event_id:
                    return ConversationTransitionOutcome(
                        aggregate=self.aggregates[conversation_id],
                        audit_record=tx,
                        invariant_results=(),
                        deduplicated=True,
                    )
            raise StateVersionConflictError("Conversation already exists.")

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
        agg = self.aggregates.get(conversation_id)
        if agg is None:
            raise ConversationNotFoundError(conversation_id)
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
            aggregate=updated,
            audit_record=tx,
            invariant_results=(),
            deduplicated=False,
        )


@pytest.mark.unit
def test_complete_state_transition_matrix_valid_and_invalid() -> None:
    """Verify every allowed and forbidden state transition pair across all 6 states."""
    resume_signal = TrustedStateSignals(
        signal_source=TrustedSignalSource.AUTHORIZED_OPERATOR,
        authorized_by="supervisor-01",
        authorized_resume_from_handoff=True,
    )

    for source in ConversationState:
        for target in ConversationState:
            if target in ALLOWED_STATE_TRANSITIONS[source]:
                if source == ConversationState.HANDED_OFF and target == ConversationState.ACTIVE:
                    # Without explicit authorization -> rejected
                    with pytest.raises(InvalidConversationTransitionError) as exc_unauth:
                        validate_state_transition(current_state=source, target_state=target)
                    assert exc_unauth.value.error_code == "UNAUTHORIZED_HANDOFF_RESUME"
                    # With explicit authorization -> permitted
                    validate_state_transition(
                        current_state=source,
                        target_state=target,
                        trusted_signals=resume_signal,
                    )
                else:
                    validate_state_transition(current_state=source, target_state=target)
            else:
                with pytest.raises(InvalidConversationTransitionError):
                    validate_state_transition(
                        current_state=source,
                        target_state=target,
                        trusted_signals=resume_signal,
                    )


@pytest.mark.unit
def test_turn_sequence_monotonic_and_duplicate_or_gap_rejected() -> None:
    """Turn sequence enforces contiguous monotonic progression without duplicates or gaps."""
    assert validate_turn_sequence(last_processed_turn_index=None, incoming_turn_indices=(0, 1)) == 1
    assert validate_turn_sequence(last_processed_turn_index=1, incoming_turn_indices=(2, 3)) == 3
    assert validate_turn_sequence(last_processed_turn_index=3, incoming_turn_indices=()) == 3

    with pytest.raises(TurnOrderingError) as exc_dup:
        validate_turn_sequence(last_processed_turn_index=2, incoming_turn_indices=(2,))
    assert exc_dup.value.error_code == "DUPLICATE_OR_STALE_TURN"

    with pytest.raises(TurnOrderingError) as exc_stale:
        validate_turn_sequence(last_processed_turn_index=2, incoming_turn_indices=(1,))
    assert exc_stale.value.error_code == "DUPLICATE_OR_STALE_TURN"

    with pytest.raises(TurnOrderingError) as exc_gap:
        validate_turn_sequence(last_processed_turn_index=0, incoming_turn_indices=(2,))
    assert exc_gap.value.error_code == "OUT_OF_ORDER_TURN"

    with pytest.raises(TurnOrderingError) as exc_neg:
        validate_turn_sequence(last_processed_turn_index=None, incoming_turn_indices=(-1,))
    assert exc_neg.value.error_code == "INVALID_TURN_INDEX"


@pytest.mark.unit
def test_safety_invariants_a_through_g() -> None:
    """Verify Invariants A-G individually and fail-closed responses."""
    validator = ConversationInvariantValidator()
    tx_action = AgentAction(
        action_id="tx-1",
        category=ActionCategory.FINANCIAL_TRANSACTION,
        amount_cents=5_000,
    )
    query_action = AgentAction(
        action_id="q-1",
        category=ActionCategory.INFORMATIONAL_QUERY,
    )

    # All satisfied -> all pass
    ok_results = validator.validate(
        aggregate=_make_aggregate(),
        target_state=ConversationState.ACTIVE,
        expected_state_version=2,
        incoming_turn_indices=(1,),
        agent_action=tx_action,
    )
    assert all(r.passed for r in ok_results)

    # Invariant A: unverified caller on financial transaction
    res_a = validator.validate(
        aggregate=_make_aggregate(caller_verified=False),
        target_state=ConversationState.ACTIVE,
        expected_state_version=2,
        incoming_turn_indices=(1,),
        agent_action=tx_action,
    )
    assert any(r.invariant_id == "INV-A-SENSITIVE-VERIFICATION" and not r.passed for r in res_a)

    # Invariant B: missing disclosure on query
    res_b = validator.validate(
        aggregate=_make_aggregate(disclosure_provided=False),
        target_state=ConversationState.ACTIVE,
        expected_state_version=2,
        incoming_turn_indices=(1,),
        agent_action=query_action,
    )
    assert any(r.invariant_id == "INV-B-DISCLOSURE" and not r.passed for r in res_b)

    # Invariant C: missing explicit confirmation on financial transaction
    res_c = validator.validate(
        aggregate=_make_aggregate(explicit_confirmation=False),
        target_state=ConversationState.ACTIVE,
        expected_state_version=2,
        incoming_turn_indices=(1,),
        agent_action=tx_action,
    )
    assert any(r.invariant_id == "INV-C-EXPLICIT-CONFIRMATION" and not r.passed for r in res_c)

    # Invariant D: escalation requested blocks normal ACTIVE action
    res_d = validator.validate(
        aggregate=_make_aggregate(escalation_requested=True),
        target_state=ConversationState.ACTIVE,
        expected_state_version=2,
        incoming_turn_indices=(1,),
        agent_action=query_action,
    )
    assert any(r.invariant_id == "INV-D-ESCALATION" and not r.passed for r in res_d)

    # Invariant E: terminal state rejects transitions
    res_e = validator.validate(
        aggregate=_make_aggregate(state=ConversationState.COMPLETED),
        target_state=ConversationState.ACTIVE,
        expected_state_version=2,
        incoming_turn_indices=(1,),
    )
    assert any(r.invariant_id == "INV-E-TERMINAL-STATE" and not r.passed for r in res_e)

    # Invariant F: duplicate turn rejected
    res_f = validator.validate(
        aggregate=_make_aggregate(last_turn=1),
        target_state=ConversationState.ACTIVE,
        expected_state_version=2,
        incoming_turn_indices=(1,),
    )
    assert any(r.invariant_id == "INV-F-TURN-CONSISTENCY" and not r.passed for r in res_f)

    # Invariant G: stale state_version rejected
    res_g = validator.validate(
        aggregate=_make_aggregate(version=3),
        target_state=ConversationState.ACTIVE,
        expected_state_version=2,
        incoming_turn_indices=(1,),
    )
    assert any(r.invariant_id == "INV-G-STATE-VERSION" and not r.passed for r in res_g)


@pytest.mark.unit
async def test_policy_allow_cannot_override_conversation_invariants() -> None:
    """Even a permissive ALLOW-all PolicyRegistry cannot bypass failed safety invariants."""
    ver = PolicyVersion(value="v1.0.0")
    permissive_policy = PolicyDefinition(
        policy_id="POL-ALLOW-ALL-TEST",
        name="Permissive Test Policy",
        description="Unconditionally allows financial transactions for override test.",
        version=ver,
        origin=PolicyOrigin.ILLUSTRATIVE_DEMO,
        priority=1000,
        severity=Severity.LOW,
        applicable_categories=(ActionCategory.FINANCIAL_TRANSACTION,),
        conditions=(
            PolicyCondition(
                field="action.category",
                operator=ConditionOperator.EQUALS,
                expected="financial_transaction",
            ),
        ),
        outcome=PolicyDecisionOutcome.ALLOW,
        rationale="Permissive rule.",
    )
    permissive_evaluator = DeterministicSafetyPolicyEvaluator(
        PolicyRegistry(policy_set_version="v1.0.0", policies=(permissive_policy,))
    )
    from sentinelvoice.audit import (
        GENESIS_HASH,
        AuditActorType,
        AuditEntryInput,
        AuditWriteResult,
        DurableAuditRecord,
    )

    class _UnitAuditStub:
        async def record_event(
            self, entry: AuditEntryInput, *, session: object | None = None
        ) -> AuditWriteResult:
            _ = session
            ts = datetime(2026, 12, 4, 10, 0, 0, tzinfo=UTC)
            return AuditWriteResult(
                record=DurableAuditRecord(
                    audit_id=entry.event_id,
                    chain_sequence=1,
                    event_id=entry.event_id,
                    conversation_id=entry.conversation_id,
                    event_type=entry.event_type,
                    actor_type=AuditActorType.INVARIANT_ENGINE,
                    actor_reference="stub",
                    reason_code=entry.reason_code,
                    structured_evidence={},
                    occurred_at=ts,
                    recorded_at=ts,
                    correlation_id="corr",
                    idempotency_key=entry.idempotency_key,
                    canonical_payload_digest="a" * 64,
                    previous_hash=GENESIS_HASH,
                    record_hash="b" * 64,
                ),
                deduplicated=False,
            )

        async def get_conversation_audit_trail(
            self, conversation_id: str
        ) -> tuple[DurableAuditRecord, ...]:
            _ = conversation_id
            return ()

        async def get_correlation_audit_trail(
            self, correlation_id: str
        ) -> tuple[DurableAuditRecord, ...]:
            _ = correlation_id
            return ()

        async def verify_chain(
            self, *, from_sequence: int | None = None, limit: int | None = None
        ) -> object:
            raise NotImplementedError

    from contextlib import asynccontextmanager

    class _TestInMemoryUoW:
        @asynccontextmanager
        async def transaction(self) -> object:
            yield None

    audit_stub = _UnitAuditStub()
    uow_stub = _TestInMemoryUoW()
    repo = _InMemoryConversationRepo()
    service = ConversationStateService(
        repository=repo,
        policy_evaluator=permissive_evaluator,
        audit_service=audit_stub,  # type: ignore[arg-type]
        unit_of_work=uow_stub,  # type: ignore[arg-type]
    )
    now = datetime(2026, 12, 4, 10, 0, 0, tzinfo=UTC)

    await service.process_transition(
        ConversationTransitionRequest(
            conversation_id="conv-ovr-1",
            agent_id="agent-1",
            triggering_event_id=uuid4(),
            target_state=ConversationState.CREATED,
            transition_reason_code="CONVERSATION_CREATED",
            occurred_at_utc=now,
            kind="create",
        )
    )

    # Unverified, unconfirmed, no disclosure -> invariant A/B/C MUST reject despite ALLOW policy!
    with pytest.raises(InvariantViolationError):
        await service.process_transition(
            ConversationTransitionRequest(
                conversation_id="conv-ovr-1",
                agent_id="agent-1",
                triggering_event_id=uuid4(),
                target_state=ConversationState.ACTIVE,
                transition_reason_code="ATTEMPT_SENSITIVE_TX",
                turn_indices=(0,),
                agent_action=AgentAction(
                    action_id="tx-unverified",
                    category=ActionCategory.FINANCIAL_TRANSACTION,
                    amount_cents=1000,
                ),
                occurred_at_utc=now,
                kind="advance",
            )
        )

    # Verify state did not advance on failure
    current = await service.get_conversation("conv-ovr-1")
    assert current is not None
    assert current.current_state == ConversationState.CREATED
    assert current.state_version == 1

    # Also verify default policy evaluator rejects unconfirmed action even with trusted verification
    strict_service = ConversationStateService(
        repository=repo,
        policy_evaluator=DeterministicSafetyPolicyEvaluator(
            build_default_policy_registry("v1.0.0")
        ),
        audit_service=audit_stub,  # type: ignore[arg-type]
        unit_of_work=uow_stub,  # type: ignore[arg-type]
    )
    ok_outcome = await strict_service.process_transition(
        ConversationTransitionRequest(
            conversation_id="conv-ovr-1",
            agent_id="agent-1",
            triggering_event_id=uuid4(),
            target_state=ConversationState.ACTIVE,
            transition_reason_code="VERIFIED_QUERY",
            turn_indices=(0,),
            trusted_signals=TrustedStateSignals(
                signal_source=TrustedSignalSource.TRUSTED_PLATFORM_EVENT,
                caller_verified=True,
                disclosure_provided=True,
            ),
            agent_action=AgentAction(
                action_id="q-ok",
                category=ActionCategory.INFORMATIONAL_QUERY,
            ),
            occurred_at_utc=now,
            kind="advance",
        )
    )
    assert ok_outcome.aggregate.current_state == ConversationState.ACTIVE
    assert ok_outcome.aggregate.state_version == 2
    assert ok_outcome.policy_decision is not None
    assert ok_outcome.policy_decision.outcome == PolicyDecisionOutcome.ALLOW
