"""Contracts for Module 9: Audit and Evidence Management."""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING, Protocol
from uuid import UUID

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

from sentinelvoice.audit.models import (
    AuditChainVerificationReport,
    AuditEntryInput,
    AuditWriteResult,
    DurableAuditRecord,
)
from sentinelvoice.domain.models import AuditRecord, NormalizedConversationEvent, RiskVerdict


class AuditBuilderProtocol(Protocol):
    """Constructs immutable, policy-versioned AuditRecord instances."""

    def build(
        self,
        *,
        audit_id: UUID,
        event: NormalizedConversationEvent,
        verdict: RiskVerdict,
        evaluated_at_utc: datetime,
    ) -> AuditRecord:
        """Assemble a tamper-evident audit record referencing event and verdict evidence."""
        ...


class AuditTrailServiceProtocol(Protocol):
    """Application boundary for sanitized, idempotent, hash-chained audit trail operations."""

    async def record_event(
        self,
        entry: AuditEntryInput,
        *,
        session: AsyncSession | None = None,
    ) -> AuditWriteResult:
        """Sanitize, hash-chain, and durably append an audit entry idempotently."""
        ...

    async def get_conversation_audit_trail(
        self, conversation_id: str
    ) -> tuple[DurableAuditRecord, ...]:
        """Retrieve ordered audit records associated with a conversation."""
        ...

    async def get_correlation_audit_trail(
        self, correlation_id: str
    ) -> tuple[DurableAuditRecord, ...]:
        """Retrieve ordered audit records associated with a correlation identifier."""
        ...

    async def verify_chain(
        self,
        *,
        from_sequence: int | None = None,
        limit: int | None = None,
    ) -> AuditChainVerificationReport:
        """Verify integrity of full or checkpointed audit hash chain."""
        ...
