"""Contracts for Module 7: Invariant Verification Engine."""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol

from sentinelvoice.domain.models import InvariantResult, NormalizedConversationEvent
from sentinelvoice.invariant_engine.models import (
    ConversationAggregate,
    ConversationTransitionAuditRecord,
    ConversationTransitionOutcome,
    ConversationTransitionRequest,
)

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession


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
        *,
        session: AsyncSession | None = None,
    ) -> ConversationTransitionOutcome:
        """Validate invariants/policy and persist atomic transition + audit history."""
        ...

    async def get_conversation(
        self,
        conversation_id: str,
        *,
        session: AsyncSession | None = None,
    ) -> ConversationAggregate | None:
        """Retrieve current ConversationAggregate from authoritative storage."""
        ...

    async def get_history(
        self, conversation_id: str
    ) -> tuple[ConversationTransitionAuditRecord, ...]:
        """Retrieve ordered transition audit records for conversation_id."""
        ...
