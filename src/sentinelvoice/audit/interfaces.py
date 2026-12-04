"""Contracts for Module 9: Audit and Evidence Management."""

from datetime import datetime
from typing import Protocol
from uuid import UUID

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
