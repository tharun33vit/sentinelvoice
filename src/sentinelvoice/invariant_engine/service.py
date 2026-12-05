"""Authoritative conversation state & safety invariant orchestration service."""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, TypeVar

from sentinelvoice.audit.models import (
    AuditActorType,
    AuditEntryInput,
    AuditEventCategory,
)
from sentinelvoice.domain.errors import (
    AuditConflictError,
    AuditPersistenceError,
    AuditSanitizationError,
    ConversationNotFoundError,
    DatabaseUnavailableError,
    InvalidConversationTransitionError,
    InvariantViolationError,
    TurnOrderingError,
)
from sentinelvoice.invariant_engine.models import (
    ConversationAggregate,
    ConversationState,
    ConversationTransitionAuditRecord,
    ConversationTransitionOutcome,
    ConversationTransitionRequest,
)
from sentinelvoice.invariant_engine.state_machine import validate_state_transition
from sentinelvoice.invariant_engine.validators import (
    ConversationInvariantValidator,
    assert_all_invariants_passed,
    compute_projected_state_flags,
    validate_turn_sequence,
)
from sentinelvoice.observability.logging import redact_sensitive_fields
from sentinelvoice.policy_engine.interfaces import DeterministicSafetyPolicyEvaluatorProtocol
from sentinelvoice.policy_engine.models import (
    PolicyDecision,
    PolicyDecisionOutcome,
    PolicyEvaluationContext,
    PolicyVersion,
)

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

    from sentinelvoice.audit.interfaces import AuditTrailServiceProtocol
    from sentinelvoice.persistence.interfaces import (
        ConversationRepositoryProtocol,
        UnitOfWorkProtocol,
    )

_logger = logging.getLogger("sentinelvoice.invariant_engine")
_T = TypeVar("_T")

_POLICY_OUTCOME_TO_AUDIT_CATEGORY = {
    PolicyDecisionOutcome.ALLOW: AuditEventCategory.ACTION_ALLOWED,
    PolicyDecisionOutcome.BLOCK: AuditEventCategory.ACTION_BLOCKED,
    PolicyDecisionOutcome.ESCALATE: AuditEventCategory.ACTION_ESCALATED,
    PolicyDecisionOutcome.REQUIRE_CONFIRMATION: AuditEventCategory.CONFIRMATION_REQUIRED,
}


class ConversationStateService:
    """Enforces state machine, Invariants A-G, policy, and fail-closed atomic auditing."""

    def __init__(
        self,
        *,
        repository: ConversationRepositoryProtocol,
        policy_evaluator: DeterministicSafetyPolicyEvaluatorProtocol,
        validator: ConversationInvariantValidator | None = None,
        audit_service: AuditTrailServiceProtocol | None = None,
        unit_of_work: UnitOfWorkProtocol | None = None,
    ) -> None:
        self._repo = repository
        self._policy_evaluator = policy_evaluator
        self._validator = validator if validator is not None else ConversationInvariantValidator()
        self._audit_service = audit_service
        self._uow = unit_of_work

    def _require_audit_service(self) -> AuditTrailServiceProtocol:
        if self._audit_service is None:
            raise AuditPersistenceError(
                "Audit service is required for safety-critical conversation transitions.",
                error_code="AUDIT_SERVICE_NOT_CONFIGURED",
            )
        return self._audit_service

    def _require_unit_of_work(self) -> UnitOfWorkProtocol:
        if self._uow is None:
            raise AuditPersistenceError(
                "Unit of work is required for atomic conversation state and audit persistence.",
                error_code="UNIT_OF_WORK_NOT_CONFIGURED",
            )
        return self._uow

    async def _run_in_uow(
        self,
        fn: Callable[[AsyncSession], Awaitable[_T]],
    ) -> _T:
        uow = self._require_unit_of_work()
        async with uow.transaction() as session:
            return await fn(session)

    async def _run_with_optional_session(
        self,
        fn: Callable[[AsyncSession], Awaitable[_T]],
        *,
        session: AsyncSession | None,
    ) -> _T:
        if session is not None:
            self._require_audit_service()
            self._require_unit_of_work()
            return await fn(session)
        return await self._run_in_uow(fn)

    async def _record_safety_audit(
        self,
        entry: AuditEntryInput,
        *,
        session: AsyncSession,
    ) -> None:
        """Persist safety-critical audit record; never swallow audit failures."""
        audit_service = self._require_audit_service()
        try:
            await audit_service.record_event(entry, session=session)
        except (
            AuditPersistenceError,
            AuditConflictError,
            AuditSanitizationError,
            DatabaseUnavailableError,
        ):
            raise
        except Exception as exc:
            raise AuditPersistenceError(
                f"Safety-critical conversation audit failed ({type(exc).__name__}).",
                error_code="AUDIT_PERSISTENCE_ERROR",
            ) from exc

    async def get_conversation(
        self,
        conversation_id: str,
        *,
        session: AsyncSession | None = None,
    ) -> ConversationAggregate | None:
        """Fetch current ConversationAggregate from PostgreSQL."""
        if session is None:
            return await self._repo.get_aggregate(conversation_id)
        return await self._repo.get_aggregate(conversation_id, session=session)

    async def get_history(
        self, conversation_id: str
    ) -> tuple[ConversationTransitionAuditRecord, ...]:
        """Fetch ordered transition audit records."""
        return await self._repo.get_transition_history(conversation_id)

    async def _emit_policy_audit_pair(
        self,
        *,
        request: ConversationTransitionRequest,
        agent_id: str,
        policy_decision: PolicyDecision,
        session: AsyncSession,
    ) -> None:
        """Record POLICY_EVALUATED and outcome-specific policy decision atomically."""
        assert request.agent_action is not None
        outcome_str = policy_decision.outcome.value
        reason_code = f"POLICY_{outcome_str.upper()}"
        evidence = {
            "action_id": request.agent_action.action_id,
            "matched_policy_ids": list(policy_decision.explanation.matched_policy_ids),
            "evaluation_status": policy_decision.explanation.evaluation_status.value,
        }
        await self._record_safety_audit(
            AuditEntryInput(
                event_id=request.triggering_event_id,
                conversation_id=request.conversation_id,
                event_type=AuditEventCategory.POLICY_EVALUATED,
                actor_type=AuditActorType.POLICY_ENGINE,
                actor_reference=agent_id,
                action_category=request.agent_action.category.value,
                decision_outcome=outcome_str,
                policy_version=policy_decision.explanation.policy_set_version,
                policy_set_digest=policy_decision.explanation.policy_set_digest,
                reason_code=reason_code,
                structured_evidence=evidence,
                occurred_at=request.occurred_at_utc,
                correlation_id=request.conversation_id,
                idempotency_key=f"policy-evaluated:{request.triggering_event_id}:{outcome_str}",
            ),
            session=session,
        )
        await self._record_safety_audit(
            AuditEntryInput(
                event_id=request.triggering_event_id,
                conversation_id=request.conversation_id,
                event_type=_POLICY_OUTCOME_TO_AUDIT_CATEGORY[policy_decision.outcome],
                actor_type=AuditActorType.POLICY_ENGINE,
                actor_reference=agent_id,
                action_category=request.agent_action.category.value,
                decision_outcome=outcome_str,
                policy_version=policy_decision.explanation.policy_set_version,
                policy_set_digest=policy_decision.explanation.policy_set_digest,
                reason_code=reason_code,
                structured_evidence=evidence,
                occurred_at=request.occurred_at_utc,
                correlation_id=request.conversation_id,
                idempotency_key=f"policy-outcome:{request.triggering_event_id}:{outcome_str}",
            ),
            session=session,
        )

    async def process_transition(
        self,
        request: ConversationTransitionRequest,
        *,
        session: AsyncSession | None = None,
    ) -> ConversationTransitionOutcome:
        """Validate transition, invariants, and policy; persist atomically with audit."""
        self._require_audit_service()
        self._require_unit_of_work()

        if request.kind == "create":
            if request.target_state != ConversationState.CREATED:
                raise InvalidConversationTransitionError(
                    "Initial conversation creation must target state 'created'.",
                    error_code="INVALID_INITIAL_STATE",
                )
            if request.turn_indices:
                raise InvalidConversationTransitionError(
                    "Initial CREATED state cannot include processed turns; transition to ACTIVE.",
                    error_code="INVALID_INITIAL_TURNS",
                )
            signals = request.trusted_signals

            async def _create_and_audit(
                active_session: AsyncSession,
            ) -> ConversationTransitionOutcome:
                inner = await self._repo.create_conversation_atomic(
                    conversation_id=request.conversation_id,
                    agent_id=request.agent_id,
                    triggering_event_id=request.triggering_event_id,
                    occurred_at_utc=request.occurred_at_utc,
                    transition_reason_code=request.transition_reason_code,
                    caller_verified=bool(signals and signals.caller_verified is True),
                    disclosure_provided=bool(signals and signals.disclosure_provided is True),
                    explicit_confirmation=False,
                    escalation_requested=bool(signals and signals.escalation_requested is True),
                    session=active_session,
                )
                if not inner.deduplicated:
                    await self._record_safety_audit(
                        AuditEntryInput(
                            event_id=request.triggering_event_id,
                            conversation_id=inner.aggregate.conversation_id,
                            event_type=AuditEventCategory.CONVERSATION_STATE_CHANGED,
                            actor_type=AuditActorType.INVARIANT_ENGINE,
                            actor_reference=inner.aggregate.agent_id,
                            reason_code=inner.audit_record.transition_reason_code,
                            structured_evidence={
                                "previous_state": None,
                                "new_state": inner.audit_record.new_state.value,
                                "state_version": inner.aggregate.state_version,
                            },
                            occurred_at=request.occurred_at_utc,
                            correlation_id=inner.aggregate.conversation_id,
                            idempotency_key=(
                                f"conv-state:{inner.aggregate.conversation_id}:"
                                f"v{inner.aggregate.state_version}"
                            ),
                        ),
                        session=active_session,
                    )
                return inner

            outcome = await self._run_with_optional_session(_create_and_audit, session=session)
            self._log_transition(outcome)
            return outcome

        # 'advance' path
        if session is None:
            aggregate = await self._repo.get_aggregate(request.conversation_id)
        else:
            aggregate = await self._repo.get_aggregate(request.conversation_id, session=session)
        if aggregate is None:
            raise ConversationNotFoundError(request.conversation_id)

        # Idempotent replay check before running state/turn checks on an already-applied event
        if session is None:
            history = await self._repo.get_transition_history(request.conversation_id)
        else:
            history = await self._repo.get_transition_history(
                request.conversation_id,
                session=session,
            )
        existing_tx = next(
            (tx for tx in history if tx.triggering_event_id == request.triggering_event_id),
            None,
        )
        if existing_tx is not None:
            return ConversationTransitionOutcome(
                aggregate=aggregate,
                audit_record=existing_tx,
                invariant_results=(),
                policy_decision=None,
                deduplicated=True,
            )

        expected_version = (
            request.expected_state_version
            if request.expected_state_version is not None
            else aggregate.state_version
        )

        # Reject any standing prior confirmation boolean in persistent storage so one confirmation
        # can never authorize a subsequent sensitive action without fresh scoped confirmation.
        eval_aggregate = aggregate.model_copy(update={"explicit_confirmation": False})

        # 1. Validate lifecycle state transition matrix & Safety Invariants A-G (fail-closed)
        try:
            validate_state_transition(
                current_state=eval_aggregate.current_state,
                target_state=request.target_state,
                trusted_signals=request.trusted_signals,
            )
            invariant_results = self._validator.validate(
                aggregate=eval_aggregate,
                target_state=request.target_state,
                expected_state_version=expected_version,
                incoming_turn_indices=request.turn_indices,
                trusted_signals=request.trusted_signals,
                agent_action=request.agent_action,
            )
            assert_all_invariants_passed(invariant_results)
        except (
            InvalidConversationTransitionError,
            InvariantViolationError,
            TurnOrderingError,
        ) as exc:
            error_code = exc.error_code
            await self._run_in_uow(
                lambda session: self._record_safety_audit(
                    AuditEntryInput(
                        event_id=request.triggering_event_id,
                        conversation_id=request.conversation_id,
                        event_type=AuditEventCategory.INVARIANT_VIOLATION,
                        actor_type=AuditActorType.INVARIANT_ENGINE,
                        actor_reference=request.agent_id,
                        action_category=(
                            request.agent_action.category.value if request.agent_action else None
                        ),
                        decision_outcome="blocked",
                        policy_version=request.policy_version,
                        reason_code=error_code,
                        structured_evidence={
                            "current_state": aggregate.current_state.value,
                            "target_state": request.target_state.value,
                            "error_code": error_code,
                        },
                        occurred_at=request.occurred_at_utc,
                        correlation_id=request.conversation_id,
                        idempotency_key=(
                            f"inv-violation:{request.triggering_event_id}:{error_code}"
                        ),
                    ),
                    session=session,
                )
            )
            raise

        # 2. Project trusted security flags and next monotonic turn index
        (
            proj_caller_verified,
            proj_disclosure_provided,
            proj_explicit_confirmation,
            proj_escalation_requested,
        ) = compute_projected_state_flags(
            aggregate=eval_aggregate,
            trusted_signals=request.trusted_signals,
            current_state=eval_aggregate.current_state,
        )
        # Never persist reusable explicit_confirmation=True into conversations storage;
        # confirmation is scoped to and atomically consumed by this transition.
        stored_explicit_confirmation = False

        next_turn_index = validate_turn_sequence(
            last_processed_turn_index=aggregate.last_processed_turn_index,
            incoming_turn_indices=request.turn_indices,
        )

        # 3. Evaluate Stage 5 Deterministic Safety Policy Engine (cannot override invariants)
        policy_decision: PolicyDecision | None = None
        if request.agent_action is not None:
            policy_ctx = PolicyEvaluationContext(
                conversation_id=aggregate.conversation_id,
                agent_id=aggregate.agent_id,
                caller_verified=proj_caller_verified,
                disclosure_provided=proj_disclosure_provided,
                explicit_confirmation=proj_explicit_confirmation,
                escalation_requested=proj_escalation_requested,
                policy_version=PolicyVersion(value=request.policy_version),
            )
            policy_decision = self._policy_evaluator.evaluate_action(
                request.agent_action,
                policy_ctx,
            )

            blocked_reason: tuple[str, str] | None = None
            if policy_decision.outcome == PolicyDecisionOutcome.BLOCK:
                blocked_reason = (
                    f"Policy engine blocked action: {policy_decision.explanation.reason}",
                    "POLICY_BLOCKED",
                )
            elif policy_decision.outcome == PolicyDecisionOutcome.REQUIRE_CONFIRMATION:
                blocked_reason = (
                    f"Action requires confirmation: {policy_decision.explanation.reason}",
                    "CONFIRMATION_REQUIRED",
                )
            elif (
                policy_decision.outcome == PolicyDecisionOutcome.ESCALATE
                and request.target_state != ConversationState.ESCALATION_PENDING
            ):
                blocked_reason = (
                    "Policy engine requires escalation transition to ESCALATION_PENDING.",
                    "ESCALATION_REQUIRED",
                )

            if blocked_reason is not None:
                await self._run_in_uow(
                    lambda session: self._emit_policy_audit_pair(
                        request=request,
                        agent_id=aggregate.agent_id,
                        policy_decision=policy_decision,
                        session=session,
                    )
                )
                raise InvariantViolationError(blocked_reason[0], error_code=blocked_reason[1])

        # 4. Atomic CAS state transition + policy + state audit in one shared transaction
        async def _advance_and_audit(
            active_session: AsyncSession,
        ) -> ConversationTransitionOutcome:
            persisted = await self._repo.apply_transition_cas(
                conversation_id=request.conversation_id,
                expected_state_version=expected_version,
                new_state=request.target_state,
                last_processed_turn_index=next_turn_index,
                caller_verified=proj_caller_verified,
                disclosure_provided=proj_disclosure_provided,
                explicit_confirmation=stored_explicit_confirmation,
                escalation_requested=proj_escalation_requested,
                triggering_event_id=request.triggering_event_id,
                transition_reason_code=request.transition_reason_code,
                occurred_at_utc=request.occurred_at_utc,
                session=active_session,
            )

            if not persisted.deduplicated:
                if policy_decision is not None:
                    await self._emit_policy_audit_pair(
                        request=request,
                        agent_id=aggregate.agent_id,
                        policy_decision=policy_decision,
                        session=active_session,
                    )

                state_event_type = AuditEventCategory.CONVERSATION_STATE_CHANGED
                if persisted.audit_record.new_state == ConversationState.HANDED_OFF:
                    state_event_type = AuditEventCategory.CONVERSATION_HANDED_OFF
                elif persisted.audit_record.new_state == ConversationState.COMPLETED:
                    state_event_type = AuditEventCategory.CONVERSATION_COMPLETED

                await self._record_safety_audit(
                    AuditEntryInput(
                        event_id=request.triggering_event_id,
                        conversation_id=persisted.aggregate.conversation_id,
                        event_type=state_event_type,
                        actor_type=(
                            AuditActorType.AUTHORIZED_OPERATOR
                            if request.trusted_signals and request.trusted_signals.authorized_by
                            else AuditActorType.INVARIANT_ENGINE
                        ),
                        actor_reference=(
                            request.trusted_signals.authorized_by
                            if request.trusted_signals and request.trusted_signals.authorized_by
                            else persisted.aggregate.agent_id
                        ),
                        reason_code=persisted.audit_record.transition_reason_code,
                        structured_evidence={
                            "previous_state": (
                                persisted.audit_record.previous_state.value
                                if persisted.audit_record.previous_state
                                else None
                            ),
                            "new_state": persisted.audit_record.new_state.value,
                            "state_version": persisted.aggregate.state_version,
                        },
                        occurred_at=request.occurred_at_utc,
                        correlation_id=persisted.aggregate.conversation_id,
                        idempotency_key=(
                            f"conv-state:{persisted.aggregate.conversation_id}:"
                            f"v{persisted.aggregate.state_version}"
                        ),
                    ),
                    session=active_session,
                )

            return ConversationTransitionOutcome(
                aggregate=persisted.aggregate,
                audit_record=persisted.audit_record,
                invariant_results=invariant_results,
                policy_decision=policy_decision,
                deduplicated=persisted.deduplicated,
            )

        result = await self._run_with_optional_session(_advance_and_audit, session=session)
        self._log_transition(result)
        return result

    def _log_transition(self, outcome: ConversationTransitionOutcome) -> None:
        safe = redact_sensitive_fields(
            {
                "conversation_id": outcome.aggregate.conversation_id,
                "previous_state": (
                    outcome.audit_record.previous_state.value
                    if outcome.audit_record.previous_state
                    else None
                ),
                "new_state": outcome.audit_record.new_state.value,
                "state_version": outcome.aggregate.state_version,
                "reason_code": outcome.audit_record.transition_reason_code,
                "deduplicated": outcome.deduplicated,
            }
        )
        _logger.info("conversation_transition %s", safe)
