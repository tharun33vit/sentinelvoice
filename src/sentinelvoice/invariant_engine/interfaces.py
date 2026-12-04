"""Contracts for Module 7: Invariant Verification Engine."""

from typing import Protocol

from sentinelvoice.domain.models import InvariantResult, NormalizedConversationEvent


class InvariantVerificationEngineProtocol(Protocol):
    """Pure verifier checking formal conversation-level ordering and safety invariants."""

    def verify(self, event: NormalizedConversationEvent) -> tuple[InvariantResult, ...]:
        """Verify all registered conversation invariants deterministically."""
        ...
