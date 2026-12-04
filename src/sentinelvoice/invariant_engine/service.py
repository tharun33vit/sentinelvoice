"""Authoritative conversation state & safety invariant orchestration service."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from sentinelvoice.domain.errors import (
    ConversationNotFoundError,
    InvalidConversationTransitionError,
    InvariantViolationError,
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
    from sentinelvoice.persistence.interfaces import ConversationRepositoryProtocol

_logger = logging.getLogger("sentinelvoice.invariant_engine")


class ConversationStateService:
    """Enforces conversation state machine, Invariants A-G, and Stage 5 policy checks."""

    def __init__(
        self,
        *,
        repository: ConversationRepositoryProtocol,
        policy_evaluator: DeterministicSafetyPolicyEvaluatorProtocol,
        validator: ConversationInvariantValidator | None = None,
    ) -> None:
        self._repo = repository
        self._policy_evaluator = policy_evaluator
        self._validator = validator if validator is not None else ConversationInvariantValidator()

    async def get_conversation(self, conversation_id: str) -> ConversationAggregate | None:
        """Fetch current ConversationAggregate from PostgreSQL."""
        return await self._repo.get_aggregate(conversation_id)

    async def get_history(
        self, conversation_id: str
    ) -> tuple[ConversationTransitionAuditRecord, ...]:
        """Fetch ordered transition audit records."""
        return await self._repo.get_transition_history(conversation_id)

    async def process_transition(
        self,
        request: ConversationTransitionRequest,
    ) -> ConversationTransitionOutcome:
        """Validate transition, invariants, and policy; persist atomically with CAS."""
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
            outcome = await self._repo.create_conversation_atomic(
                conversation_id=request.conversation_id,
                agent_id=request.agent_id,
                triggering_event_id=request.triggering_event_id,
                occurred_at_utc=request.occurred_at_utc,
                transition_reason_code=request.transition_reason_code,
                caller_verified=bool(signals and signals.caller_verified is True),
                disclosure_provided=bool(signals and signals.disclosure_provided is True),
                explicit_confirmation=bool(signals and signals.explicit_confirmation is True),
                escalation_requested=bool(signals and signals.escalation_requested is True),
            )
            self._log_transition(outcome)
            return outcome

        # 'advance' path
        aggregate = await self._repo.get_aggregate(request.conversation_id)
        if aggregate is None:
            raise ConversationNotFoundError(request.conversation_id)

        # Idempotent replay check before running state/turn checks on an already-applied event
        history = await self._repo.get_transition_history(request.conversation_id)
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

        # 1. Validate lifecycle state transition matrix
        validate_state_transition(
            current_state=aggregate.current_state,
            target_state=request.target_state,
            trusted_signals=request.trusted_signals,
        )

        # 2. Evaluate all Safety Invariants A-G (fail-closed)
        invariant_results = self._validator.validate(
            aggregate=aggregate,
            target_state=request.target_state,
            expected_state_version=expected_version,
            incoming_turn_indices=request.turn_indices,
            trusted_signals=request.trusted_signals,
            agent_action=request.agent_action,
        )
        assert_all_invariants_passed(invariant_results)

        # 3. Project trusted security flags and next monotonic turn index
        (
            proj_caller_verified,
            proj_disclosure_provided,
            proj_explicit_confirmation,
            proj_escalation_requested,
        ) = compute_projected_state_flags(
            aggregate=aggregate,
            trusted_signals=request.trusted_signals,
        )

        next_turn_index = validate_turn_sequence(
            last_processed_turn_index=aggregate.last_processed_turn_index,
            incoming_turn_indices=request.turn_indices,
        )

        # 4. Evaluate Stage 5 Deterministic Safety Policy Engine (cannot override invariants)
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
            if policy_decision.outcome == PolicyDecisionOutcome.BLOCK:
                raise InvariantViolationError(
                    f"Policy engine blocked action: {policy_decision.explanation.reason}",
                    error_code="POLICY_BLOCKED",
                )
            if policy_decision.outcome == PolicyDecisionOutcome.REQUIRE_CONFIRMATION:
                raise InvariantViolationError(
                    f"Action requires confirmation: {policy_decision.explanation.reason}",
                    error_code="CONFIRMATION_REQUIRED",
                )
            if (
                policy_decision.outcome == PolicyDecisionOutcome.ESCALATE
                and request.target_state != ConversationState.ESCALATION_PENDING
            ):
                raise InvariantViolationError(
                    "Policy engine requires escalation transition to ESCALATION_PENDING.",
                    error_code="ESCALATION_REQUIRED",
                )

        # 5. Atomic CAS persistence + audit transition history
        persisted = await self._repo.apply_transition_cas(
            conversation_id=request.conversation_id,
            expected_state_version=expected_version,
            new_state=request.target_state,
            last_processed_turn_index=next_turn_index,
            caller_verified=proj_caller_verified,
            disclosure_provided=proj_disclosure_provided,
            explicit_confirmation=proj_explicit_confirmation,
            escalation_requested=proj_escalation_requested,
            triggering_event_id=request.triggering_event_id,
            transition_reason_code=request.transition_reason_code,
            occurred_at_utc=request.occurred_at_utc,
        )

        result = ConversationTransitionOutcome(
            aggregate=persisted.aggregate,
            audit_record=persisted.audit_record,
            invariant_results=invariant_results,
            policy_decision=policy_decision,
            deduplicated=persisted.deduplicated,
        )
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
