"""Contracts for Module 7: Invariant Verification Engine."""

from typing import Protocol

from sentinelvoice.domain.models import InvariantResult, NormalizedConversationEvent
from sentinelvoice.invariant_engine.models import (
    ConversationAggregate,
    ConversationTransitionAuditRecord,
    ConversationTransitionOutcome,
    ConversationTransitionRequest,
)


class InvariantVerificationEngineProtocol(Protocol):
    """Pure verifier checking formal conversation-level ordering and safety invariants."""

    def verify(self, event: NormalizedConversationEvent) -> tuple[InvariantResult, ...]:
        """Verify all registered conversation invariants deterministically."""
        ...


class ConversationStateServiceProtocol(Protocol):
    """Authoritative service enforcing lifecycle transitions and invariants."""

    async def process_transition(
        self,
        request: ConversationTransitionRequest,
    ) -> ConversationTransitionOutcome:
        """Validate invariants/policy and persist atomic transition + audit history."""
        ...

    async def get_conversation(self, conversation_id: str) -> ConversationAggregate | None:
        """Retrieve current ConversationAggregate from authoritative storage."""
        ...

    async def get_history(
        self, conversation_id: str
    ) -> tuple[ConversationTransitionAuditRecord, ...]:
        """Retrieve ordered transition audit records for conversation_id."""
        ...
