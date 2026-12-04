"""Module 7: Invariant Verification Engine — conversation state-machine invariants."""

from sentinelvoice.invariant_engine.handler import ConversationOutboxHandler
from sentinelvoice.invariant_engine.interfaces import (
    ConversationStateServiceProtocol,
    InvariantVerificationEngineProtocol,
)
from sentinelvoice.invariant_engine.models import (
    TERMINAL_CONVERSATION_STATES,
    ConversationAggregate,
    ConversationState,
    ConversationTransitionAuditRecord,
    ConversationTransitionOutcome,
    ConversationTransitionRequest,
    TrustedSignalSource,
    TrustedStateSignals,
)
from sentinelvoice.invariant_engine.service import ConversationStateService
from sentinelvoice.invariant_engine.state_machine import (
    ALLOWED_STATE_TRANSITIONS,
    validate_state_transition,
)
from sentinelvoice.invariant_engine.validators import (
    ConversationInvariantValidator,
    assert_all_invariants_passed,
    compute_projected_state_flags,
    validate_turn_sequence,
)

__all__ = [
    "ALLOWED_STATE_TRANSITIONS",
    "TERMINAL_CONVERSATION_STATES",
    "ConversationAggregate",
    "ConversationInvariantValidator",
    "ConversationOutboxHandler",
    "ConversationState",
    "ConversationStateService",
    "ConversationStateServiceProtocol",
    "ConversationTransitionAuditRecord",
    "ConversationTransitionOutcome",
    "ConversationTransitionRequest",
    "InvariantVerificationEngineProtocol",
    "TrustedSignalSource",
    "TrustedStateSignals",
    "assert_all_invariants_passed",
    "compute_projected_state_flags",
    "validate_state_transition",
    "validate_turn_sequence",
]
