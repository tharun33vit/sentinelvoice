"""Explicit, deterministic conversation lifecycle state machine."""

from sentinelvoice.domain.errors import InvalidConversationTransitionError
from sentinelvoice.invariant_engine.models import (
    TERMINAL_CONVERSATION_STATES,
    ConversationState,
    TrustedStateSignals,
)

# Explicit allowed state transition matrix.
# Terminal states (COMPLETED, ABORTED) have empty outgoing sets.
ALLOWED_STATE_TRANSITIONS: dict[ConversationState, frozenset[ConversationState]] = {
    ConversationState.CREATED: frozenset(
        {
            ConversationState.ACTIVE,
            ConversationState.ESCALATION_PENDING,
            ConversationState.ABORTED,
        }
    ),
    ConversationState.ACTIVE: frozenset(
        {
            ConversationState.ACTIVE,
            ConversationState.ESCALATION_PENDING,
            ConversationState.COMPLETED,
            ConversationState.ABORTED,
        }
    ),
    ConversationState.ESCALATION_PENDING: frozenset(
        {
            ConversationState.HANDED_OFF,
            ConversationState.ABORTED,
        }
    ),
    ConversationState.HANDED_OFF: frozenset(
        {
            ConversationState.ACTIVE,  # Permitted ONLY with explicit authorized resume signal.
            ConversationState.COMPLETED,
            ConversationState.ABORTED,
        }
    ),
    ConversationState.COMPLETED: frozenset(),
    ConversationState.ABORTED: frozenset(),
}


def validate_state_transition(
    *,
    current_state: ConversationState,
    target_state: ConversationState,
    trusted_signals: TrustedStateSignals | None = None,
) -> None:
    """Validate that `current_state -> target_state` is strictly permitted."""
    if current_state in TERMINAL_CONVERSATION_STATES:
        raise InvalidConversationTransitionError(
            f"Conversation in terminal state '{current_state.value}' cannot transition "
            f"to '{target_state.value}'.",
            error_code="TERMINAL_STATE_IMMUTABLE",
        )

    allowed_targets = ALLOWED_STATE_TRANSITIONS[current_state]
    if target_state not in allowed_targets:
        raise InvalidConversationTransitionError(
            f"Transition '{current_state.value} -> {target_state.value}' is not permitted.",
            error_code="INVALID_CONVERSATION_TRANSITION",
        )

    if current_state == ConversationState.HANDED_OFF and target_state == ConversationState.ACTIVE:
        if trusted_signals is None or not trusted_signals.authorized_resume_from_handoff:
            raise InvalidConversationTransitionError(
                "Transition 'handed_off -> active' requires an explicitly authorized "
                "resume signal from an operator.",
                error_code="UNAUTHORIZED_HANDOFF_RESUME",
            )
