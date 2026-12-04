"""Contracts for Module 10: Persistence Layer."""

from dataclasses import dataclass
from datetime import datetime
from typing import Protocol
from uuid import UUID

from sentinelvoice.domain.models import (
    AuditRecord,
    IngestionReceipt,
    NormalizedConversationEvent,
    OutboxRecord,
    OutboxStatus,
)
from sentinelvoice.invariant_engine.models import (
    ConversationAggregate,
    ConversationState,
    ConversationTransitionAuditRecord,
    ConversationTransitionOutcome,
)


@dataclass(frozen=True, slots=True)
class OutboxClaimBatch:
    """Result of an atomic outbox claim sweep including recovery telemetry."""

    records: tuple[OutboxRecord, ...]
    reclaimed_count: int
    dead_lettered_count: int


class IngestionRepositoryProtocol(Protocol):
    """Durable write-ahead storage for ingested events and outbox atomicity."""

    async def persist_event_and_outbox(
        self,
        *,
        event: NormalizedConversationEvent,
        outbox_id: UUID,
    ) -> IngestionReceipt:
        """Atomically insert ingestion_event + outbox_event or resolve idempotency conflict."""
        ...

    async def ping(self) -> bool:
        """Verify PostgreSQL connectivity via lightweight query."""
        ...


class OutboxRepositoryProtocol(Protocol):
    """Durable transactional outbox contract for asynchronous processing workers."""

    async def claim_batch(
        self,
        *,
        limit: int,
        now_utc: datetime,
        lease_duration_seconds: float = 30.0,
        max_lease_reclaims: int = 3,
    ) -> OutboxClaimBatch:
        """Claim eligible events and quarantine rows exceeding max_lease_reclaims."""
        ...

    async def claim_pending_events(
        self,
        *,
        limit: int,
        now_utc: datetime,
        lease_duration_seconds: float = 30.0,
        max_lease_reclaims: int = 3,
    ) -> tuple[OutboxRecord, ...]:
        """Claim due pending/retrying or lease-expired events with FOR UPDATE SKIP LOCKED."""
        ...

    async def renew_lease(
        self,
        *,
        outbox_id: UUID,
        lease_token: UUID,
        now_utc: datetime,
        lease_duration_seconds: float,
    ) -> datetime:
        """Extend locked_until for an active processing event owned by lease_token."""
        ...

    async def mark_completed(
        self,
        *,
        outbox_id: UUID,
        lease_token: UUID,
        processed_at: datetime,
    ) -> None:
        """Transition a currently leased processing event to completed atomically."""
        ...

    async def mark_retry_or_dead_letter(
        self,
        *,
        outbox_id: UUID,
        lease_token: UUID,
        max_attempts: int,
        next_attempt_at: datetime,
        error_code: str,
    ) -> OutboxStatus:
        """Increment attempt_count and move leased event to retrying or dead_letter."""
        ...

    async def get_by_ingestion_event_id(
        self,
        ingestion_event_id: UUID,
    ) -> OutboxRecord | None:
        """Fetch outbox record associated with a specific ingestion event."""
        ...


class ProcessingReceiptRepositoryProtocol(Protocol):
    """Durable idempotency receipt contract preventing duplicate handler side effects."""

    async def record_receipt_idempotent(
        self,
        *,
        ingestion_event_id: UUID,
        outbox_event_id: UUID,
        handler_name: str,
        processed_at: datetime,
    ) -> bool:
        """Record receipt atomically; return True if newly recorded, False on duplicate delivery."""
        ...


class AuditRepositoryProtocol(Protocol):
    """Append-only persistence contract for evidence-backed audit records."""

    async def save_audit_atomic(self, record: AuditRecord) -> None:
        """Persist AuditRecord and mark corresponding ingestion event COMPLETED."""
        ...

    async def get_by_event_id(self, event_id: UUID) -> AuditRecord | None:
        """Retrieve an audit record by its ingestion event ID."""
        ...


class ConversationRepositoryProtocol(Protocol):
    """Authoritative PostgreSQL persistence contract for conversation aggregates."""

    async def get_aggregate(self, conversation_id: str) -> ConversationAggregate | None:
        """Fetch current ConversationAggregate or None if it does not exist."""
        ...

    async def get_transition_history(
        self, conversation_id: str
    ) -> tuple[ConversationTransitionAuditRecord, ...]:
        """Return ordered immutable state-transition audit records for conversation_id."""
        ...

    async def create_conversation_atomic(
        self,
        *,
        conversation_id: str,
        agent_id: str,
        triggering_event_id: UUID,
        occurred_at_utc: datetime,
        transition_reason_code: str = "CONVERSATION_CREATED",
        caller_verified: bool = False,
        disclosure_provided: bool = False,
        explicit_confirmation: bool = False,
        escalation_requested: bool = False,
    ) -> ConversationTransitionOutcome:
        """Atomically create a CREATED aggregate and initial transition audit record."""
        ...

    async def apply_transition_cas(
        self,
        *,
        conversation_id: str,
        expected_state_version: int,
        new_state: ConversationState,
        last_processed_turn_index: int | None,
        caller_verified: bool,
        disclosure_provided: bool,
        explicit_confirmation: bool,
        escalation_requested: bool,
        triggering_event_id: UUID,
        transition_reason_code: str,
        occurred_at_utc: datetime,
    ) -> ConversationTransitionOutcome:
        """Atomically advance conversation state with state_version CAS and audit history."""
        ...
