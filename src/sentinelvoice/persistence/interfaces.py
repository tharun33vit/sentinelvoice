"""Contracts for Module 10: Persistence Layer."""

from __future__ import annotations

from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING, Any, Protocol
from uuid import UUID

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

from sentinelvoice.audit.models import (
    AuditActorType,
    AuditChainHeadState,
    AuditEventCategory,
    AuditWriteResult,
    DurableAuditRecord,
)
from sentinelvoice.domain.models import (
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


class UnitOfWorkProtocol(Protocol):
    """Outer transaction boundary managing an atomic caller-owned session."""

    def transaction(self) -> AbstractAsyncContextManager[AsyncSession]:
        """Yield a single active transaction session; commit on exit or roll back on error."""
        ...


class IngestionRepositoryProtocol(Protocol):
    """Durable write-ahead storage for ingested events and outbox atomicity."""

    async def persist_event_and_outbox(
        self,
        *,
        event: NormalizedConversationEvent,
        outbox_id: UUID,
        session: AsyncSession | None = None,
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
        session: AsyncSession | None = None,
    ) -> bool:
        """Record receipt atomically; return True if newly recorded, False on duplicate delivery."""
        ...


class AuditRepositoryProtocol(Protocol):
    """Append-only PostgreSQL persistence contract for hash-chained audit records."""

    async def append_audit_record(
        self,
        *,
        audit_id: UUID,
        event_id: UUID,
        conversation_id: str | None,
        ingestion_event_id: UUID | None,
        outbox_event_id: UUID | None,
        event_type: AuditEventCategory,
        actor_type: AuditActorType,
        actor_reference: str,
        action_category: str | None,
        decision_outcome: str | None,
        policy_version: str | None,
        policy_set_digest: str | None,
        reason_code: str,
        structured_evidence: dict[str, Any],
        occurred_at: datetime,
        recorded_at: datetime,
        correlation_id: str,
        idempotency_key: str,
        canonical_payload_digest: str,
        session: AsyncSession | None = None,
    ) -> AuditWriteResult:
        """Atomically append hash-chained audit record or resolve idempotency replay/conflict."""
        ...

    async def get_by_idempotency_key(self, idempotency_key: str) -> DurableAuditRecord | None:
        """Retrieve a persisted audit record by its idempotency key."""
        ...

    async def list_by_conversation_id(self, conversation_id: str) -> tuple[DurableAuditRecord, ...]:
        """Return ordered durable audit records for a conversation."""
        ...

    async def list_by_correlation_id(self, correlation_id: str) -> tuple[DurableAuditRecord, ...]:
        """Return ordered durable audit records for a correlation identifier."""
        ...

    async def list_chain_records(
        self,
        *,
        from_sequence: int | None = None,
        limit: int | None = None,
    ) -> tuple[DurableAuditRecord, ...]:
        """Return hash-chained audit records in ascending chain_sequence order."""
        ...

    async def get_record_hash_by_sequence(self, chain_sequence: int) -> str | None:
        """Return record_hash for a given chain_sequence, or None if not present."""
        ...

    async def get_chain_head(self) -> AuditChainHeadState | None:
        """Return persisted global audit_chain_head state, or None if missing."""
        ...


class ConversationRepositoryProtocol(Protocol):
    """Authoritative PostgreSQL persistence contract for conversation aggregates."""

    async def get_aggregate(
        self,
        conversation_id: str,
        *,
        session: AsyncSession | None = None,
    ) -> ConversationAggregate | None:
        """Fetch current ConversationAggregate or None if it does not exist."""
        ...

    async def get_transition_history(
        self,
        conversation_id: str,
        *,
        session: AsyncSession | None = None,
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
        session: AsyncSession | None = None,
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
        session: AsyncSession | None = None,
    ) -> ConversationTransitionOutcome:
        """Atomically advance conversation state with state_version CAS and audit history."""
        ...
