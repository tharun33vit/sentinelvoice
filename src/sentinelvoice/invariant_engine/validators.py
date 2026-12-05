"""Dedicated deterministic conversation safety & ordering invariant validators."""

from sentinelvoice.domain.errors import (
    InvariantViolationError,
    StateVersionConflictError,
    TurnOrderingError,
)
from sentinelvoice.domain.models import InvariantResult, NormalizedConversationEvent, Severity
from sentinelvoice.invariant_engine.models import (
    TERMINAL_CONVERSATION_STATES,
    ConversationAggregate,
    ConversationState,
    TrustedStateSignals,
)
from sentinelvoice.policy_engine.models import ActionCategory, AgentAction

_SENSITIVE_ACTION_CATEGORIES = frozenset(
    {
        ActionCategory.FINANCIAL_TRANSACTION,
        ActionCategory.ACCOUNT_MODIFICATION,
        ActionCategory.PII_DISCLOSURE,
    }
)
_DISCLOSURE_REQUIRED_CATEGORIES = frozenset(
    {
        ActionCategory.INFORMATIONAL_QUERY,
        ActionCategory.FINANCIAL_TRANSACTION,
        ActionCategory.ACCOUNT_MODIFICATION,
        ActionCategory.PII_DISCLOSURE,
    }
)
_CONFIRMATION_REQUIRED_CATEGORIES = frozenset(
    {
        ActionCategory.FINANCIAL_TRANSACTION,
        ActionCategory.ACCOUNT_MODIFICATION,
    }
)
_NORMAL_AGENT_CATEGORIES = frozenset(
    {
        ActionCategory.INFORMATIONAL_QUERY,
        ActionCategory.FINANCIAL_TRANSACTION,
        ActionCategory.ACCOUNT_MODIFICATION,
        ActionCategory.PII_DISCLOSURE,
        ActionCategory.DISCLOSURE_NOTICE,
    }
)


def compute_projected_state_flags(
    *,
    aggregate: ConversationAggregate,
    trusted_signals: TrustedStateSignals | None,
    current_state: ConversationState | None = None,
) -> tuple[bool, bool, bool, bool]:
    """Compute trusted security flags for the current transition evaluation.

    - caller_verified and disclosure_provided are monotonic once established.
    - escalation_requested is cleared on authorized resume from HANDED_OFF.
    - explicit_confirmation is single-use per sensitive action and never carried globally.
    """
    caller_verified = aggregate.caller_verified
    disclosure_provided = aggregate.disclosure_provided
    explicit_confirmation = aggregate.explicit_confirmation
    escalation_requested = aggregate.escalation_requested

    if trusted_signals is not None:
        if trusted_signals.caller_verified is True:
            caller_verified = True
        if trusted_signals.disclosure_provided is True:
            disclosure_provided = True

        active_state = current_state if current_state is not None else aggregate.current_state
        if (
            trusted_signals.authorized_resume_from_handoff
            and active_state == ConversationState.HANDED_OFF
        ):
            if trusted_signals.escalation_requested is True:
                escalation_requested = True
            else:
                escalation_requested = False
        elif trusted_signals.escalation_requested is True:
            escalation_requested = True

        if trusted_signals.explicit_confirmation is not None:
            explicit_confirmation = trusted_signals.explicit_confirmation

    return (
        caller_verified,
        disclosure_provided,
        explicit_confirmation,
        escalation_requested,
    )


def _evaluate_scoped_confirmation(
    *,
    aggregate_confirmation: bool,
    trusted_signals: TrustedStateSignals | None,
    incoming_turn_indices: tuple[int, ...],
    agent_action: AgentAction,
) -> tuple[bool, str]:
    """Verify action- or turn-bound explicit confirmation for state-changing actions."""
    if trusted_signals is None:
        if aggregate_confirmation is True:
            return True, "Trusted explicit confirmation established."
        return (
            False,
            f"Action '{agent_action.category.value}' requires scoped explicit confirmation.",
        )

    if trusted_signals.explicit_confirmation is False:
        return False, f"Action '{agent_action.category.value}' explicit confirmation was denied."

    if trusted_signals.explicit_confirmation is None:
        if aggregate_confirmation is True:
            return True, "Trusted explicit confirmation established."
        return (
            False,
            f"Action '{agent_action.category.value}' requires scoped explicit confirmation.",
        )

    has_action_scope = trusted_signals.confirmed_action_id is not None
    has_turn_scope = trusted_signals.confirmed_turn_index is not None
    if not has_action_scope and not has_turn_scope:
        return (
            False,
            f"Action '{agent_action.category.value}' requires explicit confirmation scoped by "
            "confirmed_action_id or confirmed_turn_index.",
        )

    if has_action_scope and trusted_signals.confirmed_action_id != agent_action.action_id:
        return (
            False,
            f"Confirmation action_id '{trusted_signals.confirmed_action_id}' does not match "
            f"action '{agent_action.action_id}'.",
        )

    if has_turn_scope and trusted_signals.confirmed_turn_index not in incoming_turn_indices:
        return (
            False,
            f"Confirmation turn_index {trusted_signals.confirmed_turn_index} does not match "
            f"active turn indices {incoming_turn_indices}.",
        )

    return True, "Trusted scoped explicit confirmation verified."


def validate_turn_sequence(
    *,
    last_processed_turn_index: int | None,
    incoming_turn_indices: tuple[int, ...],
) -> int | None:
    """Enforce strict monotonic contiguous turn ordering (no duplicates or gaps)."""
    if not incoming_turn_indices:
        return last_processed_turn_index

    expected_next = 0 if last_processed_turn_index is None else last_processed_turn_index + 1
    current_last = last_processed_turn_index

    for idx in incoming_turn_indices:
        if idx < 0:
            raise TurnOrderingError(
                f"Turn index {idx} cannot be negative.",
                error_code="INVALID_TURN_INDEX",
            )
        if current_last is not None and idx <= current_last:
            raise TurnOrderingError(
                f"Duplicate or stale turn_index {idx} (last processed is {current_last}).",
                error_code="DUPLICATE_OR_STALE_TURN",
            )
        if idx != expected_next:
            raise TurnOrderingError(
                f"Out-of-order turn_index {idx}; expected monotonic index {expected_next}.",
                error_code="OUT_OF_ORDER_TURN",
            )
        current_last = idx
        expected_next += 1

    return current_last


class ConversationInvariantValidator:
    """Pure deterministic validator enforcing Safety Invariants A through G."""

    def validate(
        self,
        *,
        aggregate: ConversationAggregate,
        target_state: ConversationState,
        expected_state_version: int,
        incoming_turn_indices: tuple[int, ...],
        trusted_signals: TrustedStateSignals | None = None,
        agent_action: AgentAction | None = None,
    ) -> tuple[InvariantResult, ...]:
        """Verify Invariants A-G deterministically; fail closed on any violation."""
        results: list[InvariantResult] = []
        latest_turn = incoming_turn_indices[-1] if incoming_turn_indices else None

        # Invariant G — State version optimistic concurrency match
        version_ok = aggregate.state_version == expected_state_version
        results.append(
            InvariantResult(
                invariant_id="INV-G-STATE-VERSION",
                passed=version_ok,
                severity=Severity.HIGH,
                turn_index=latest_turn,
                rationale=(
                    "Expected state_version matches current aggregate state_version."
                    if version_ok
                    else (
                        f"Stale state_version {expected_state_version}; "
                        f"current version is {aggregate.state_version}."
                    )
                ),
            )
        )

        # Invariant E — Terminal state protection
        terminal_ok = aggregate.current_state not in TERMINAL_CONVERSATION_STATES
        results.append(
            InvariantResult(
                invariant_id="INV-E-TERMINAL-STATE",
                passed=terminal_ok,
                severity=Severity.CRITICAL,
                turn_index=latest_turn,
                rationale=(
                    "Conversation is non-terminal."
                    if terminal_ok
                    else f"Conversation is in terminal state '{aggregate.current_state.value}'."
                ),
            )
        )

        # Invariant F — Turn consistency & monotonic sequencing
        turn_ok = True
        turn_rationale = "Turn sequence is strictly monotonic."
        try:
            validate_turn_sequence(
                last_processed_turn_index=aggregate.last_processed_turn_index,
                incoming_turn_indices=incoming_turn_indices,
            )
        except TurnOrderingError as exc:
            turn_ok = False
            turn_rationale = str(exc)

        results.append(
            InvariantResult(
                invariant_id="INV-F-TURN-CONSISTENCY",
                passed=turn_ok,
                severity=Severity.HIGH,
                turn_index=latest_turn,
                rationale=turn_rationale,
            )
        )

        (
            caller_verified,
            disclosure_provided,
            explicit_confirmation,
            escalation_requested,
        ) = compute_projected_state_flags(
            aggregate=aggregate,
            trusted_signals=trusted_signals,
            current_state=aggregate.current_state,
        )

        # Invariant D — Escalation containment
        escalation_ok = True
        escalation_rationale = "No unauthorized execution during escalation."
        is_resuming_from_handoff = (
            aggregate.current_state == ConversationState.HANDED_OFF
            and target_state == ConversationState.ACTIVE
            and trusted_signals is not None
            and trusted_signals.authorized_resume_from_handoff
            and trusted_signals.escalation_requested is not True
        )
        if not is_resuming_from_handoff:
            if (
                trusted_signals is not None
                and trusted_signals.authorized_resume_from_handoff
                and trusted_signals.escalation_requested is True
            ):
                escalation_ok = False
                escalation_rationale = (
                    "Contradictory signals: authorized_resume_from_handoff cannot request "
                    "escalation."
                )
            elif (
                aggregate.current_state
                in (ConversationState.ESCALATION_PENDING, ConversationState.HANDED_OFF)
                and agent_action is not None
                and agent_action.category in _NORMAL_AGENT_CATEGORIES
            ):
                escalation_ok = False
                escalation_rationale = (
                    f"Normal agent action '{agent_action.category.value}' is forbidden "
                    f"while conversation is '{aggregate.current_state.value}'."
                )
            elif (
                escalation_requested
                and target_state == ConversationState.ACTIVE
                and (trusted_signals is None or not trusted_signals.authorized_resume_from_handoff)
            ):
                escalation_ok = False
                escalation_rationale = (
                    "Escalation-requested conversation cannot remain or resume in ACTIVE state."
                )
            elif (
                escalation_requested
                and agent_action is not None
                and agent_action.category in _NORMAL_AGENT_CATEGORIES
            ):
                escalation_ok = False
                escalation_rationale = (
                    "Escalation-requested conversation blocks normal agent action execution."
                )

        results.append(
            InvariantResult(
                invariant_id="INV-D-ESCALATION",
                passed=escalation_ok,
                severity=Severity.HIGH,
                turn_index=latest_turn,
                rationale=escalation_rationale,
            )
        )

        # Action-gated invariants A, B, C
        if agent_action is not None:
            cat = agent_action.category

            # Invariant A — Sensitive action verification
            if cat in _SENSITIVE_ACTION_CATEGORIES:
                ver_ok = caller_verified is True
                results.append(
                    InvariantResult(
                        invariant_id="INV-A-SENSITIVE-VERIFICATION",
                        passed=ver_ok,
                        severity=Severity.CRITICAL,
                        turn_index=latest_turn,
                        rationale=(
                            "Caller verification established for sensitive action."
                            if ver_ok
                            else f"Action '{cat.value}' requires trusted caller verification."
                        ),
                    )
                )

            # Invariant B — Disclosure before operational action
            if cat in _DISCLOSURE_REQUIRED_CATEGORIES:
                disc_ok = disclosure_provided is True
                results.append(
                    InvariantResult(
                        invariant_id="INV-B-DISCLOSURE",
                        passed=disc_ok,
                        severity=Severity.HIGH,
                        turn_index=latest_turn,
                        rationale=(
                            "Mandatory disclosure established."
                            if disc_ok
                            else f"Action '{cat.value}' requires mandatory prior disclosure."
                        ),
                    )
                )

            # Invariant C — Explicit single-action/turn confirmation for state-changing actions
            if cat in _CONFIRMATION_REQUIRED_CATEGORIES:
                conf_ok, conf_rationale = _evaluate_scoped_confirmation(
                    aggregate_confirmation=aggregate.explicit_confirmation,
                    trusted_signals=trusted_signals,
                    incoming_turn_indices=incoming_turn_indices,
                    agent_action=agent_action,
                )
                results.append(
                    InvariantResult(
                        invariant_id="INV-C-EXPLICIT-CONFIRMATION",
                        passed=conf_ok,
                        severity=Severity.HIGH,
                        turn_index=latest_turn,
                        rationale=conf_rationale,
                    )
                )

        return tuple(results)

    def verify_event_ordering(
        self,
        *,
        event: NormalizedConversationEvent,
        last_processed_turn_index: int | None,
    ) -> tuple[InvariantResult, ...]:
        """Check turn ordering invariant for a NormalizedConversationEvent."""
        turn_indices = tuple(turn.turn_index for turn in event.turns)
        try:
            validate_turn_sequence(
                last_processed_turn_index=last_processed_turn_index,
                incoming_turn_indices=turn_indices,
            )
            return (
                InvariantResult(
                    invariant_id="INV-F-TURN-CONSISTENCY",
                    passed=True,
                    severity=Severity.HIGH,
                    turn_index=turn_indices[-1] if turn_indices else None,
                    rationale="Incoming event turn indices are strictly monotonic.",
                ),
            )
        except TurnOrderingError as exc:
            return (
                InvariantResult(
                    invariant_id="INV-F-TURN-CONSISTENCY",
                    passed=False,
                    severity=Severity.HIGH,
                    turn_index=turn_indices[-1] if turn_indices else None,
                    rationale=str(exc),
                ),
            )


def assert_all_invariants_passed(results: tuple[InvariantResult, ...]) -> None:
    """Raise the appropriate typed domain exception if any invariant failed."""
    failed = [item for item in results if not item.passed]
    if not failed:
        return
    primary = failed[0]
    if primary.invariant_id == "INV-G-STATE-VERSION":
        raise StateVersionConflictError(primary.rationale)
    if primary.invariant_id == "INV-F-TURN-CONSISTENCY":
        raise TurnOrderingError(primary.rationale)
    raise InvariantViolationError(
        f"{primary.invariant_id}: {primary.rationale}",
        error_code=primary.invariant_id.replace("-", "_"),
    )
