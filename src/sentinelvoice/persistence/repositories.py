"""PostgreSQL 16 repository implementations using SQLAlchemy 2 AsyncIO."""

import hmac
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import and_, func, or_, select, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from sentinelvoice.audit.hash_chain import GENESIS_HASH, compute_audit_record_hash
from sentinelvoice.audit.models import (
    AuditActorType,
    AuditChainHeadState,
    AuditEventCategory,
    AuditWriteResult,
    DurableAuditRecord,
)
from sentinelvoice.domain.errors import (
    AuditConflictError,
    ConversationNotFoundError,
    DatabaseUnavailableError,
    IdempotencyConflictError,
    InvalidOutboxTransitionError,
    OutboxLeaseLostError,
    PermanentValidationError,
    StateVersionConflictError,
)
from sentinelvoice.domain.models import (
    EventStatus,
    EventType,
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
from sentinelvoice.persistence.interfaces import OutboxClaimBatch
from sentinelvoice.persistence.models import (
    AuditChainHeadORM,
    AuditRecordORM,
    ConversationORM,
    ConversationStateTransitionORM,
    IngestionEventORM,
    OutboxEventORM,
    OutboxProcessingReceiptORM,
)

_LEASE_RECLAIM_LIMIT_ERROR = "LEASE_RECLAIM_LIMIT_EXCEEDED"


@asynccontextmanager
async def _transaction_scope(
    session_factory: async_sessionmaker[AsyncSession],
    caller_session: AsyncSession | None,
) -> AsyncIterator[AsyncSession]:
    """Use caller-owned session without managing TX lifecycle, or manage standalone TX."""
    if caller_session is not None:
        yield caller_session
        return
    async with session_factory() as own_session:
        async with own_session.begin():
            yield own_session


@asynccontextmanager
async def _read_session_scope(
    session_factory: async_sessionmaker[AsyncSession],
    caller_session: AsyncSession | None,
) -> AsyncIterator[AsyncSession]:
    """Use caller-owned session untouched, or open a short-lived read-only session."""
    if caller_session is not None:
        yield caller_session
        return
    async with session_factory() as own_session:
        yield own_session


def _require_utc(dt: datetime, *, field_name: str) -> datetime:
    """Validate datetime is timezone-aware and convert deterministically to UTC."""
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise PermanentValidationError(
            f"Field '{field_name}' must be timezone-aware.",
            error_code="INVALID_TIMESTAMP",
        )
    return dt.astimezone(UTC)


def _sanitize_error_code(error_code: str) -> str:
    """Normalize diagnostic error code to safe, bounded identifier characters."""
    cleaned = "".join(ch for ch in error_code.strip() if ch.isalnum() or ch in ("_", "-", "."))
    return cleaned[:64] if cleaned else "PROCESSING_ERROR"


def _outbox_orm_to_record(row: OutboxEventORM) -> OutboxRecord:
    """Map OutboxEventORM row into immutable OutboxRecord domain model."""
    return OutboxRecord(
        id=row.id,
        ingestion_event_id=row.ingestion_event_id,
        event_type=EventType(row.event_type),
        payload=dict(row.payload),
        status=OutboxStatus(row.status),
        attempt_count=row.attempt_count,
        reclaim_count=row.reclaim_count,
        next_attempt_at=row.next_attempt_at,
        locked_until=row.locked_until,
        lease_token=row.lease_token,
        last_error_code=row.last_error_code,
        created_at=row.created_at,
        processed_at=row.processed_at,
    )


class PostgresIngestionRepository:
    """Atomic idempotent ingestion + outbox persistence against PostgreSQL."""

    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._session_factory = session_factory

    async def ping(self) -> bool:
        """Run lightweight SELECT 1 probe; return False on DB errors."""
        try:
            async with self._session_factory() as session:
                await session.execute(text("SELECT 1"))
            return True
        except (SQLAlchemyError, OSError, TimeoutError):
            return False

    async def persist_event_and_outbox(
        self,
        *,
        event: NormalizedConversationEvent,
        outbox_id: UUID,
        session: AsyncSession | None = None,
    ) -> IngestionReceipt:
        """Atomically persist ingestion_event + outbox_event with race-safe idempotency."""
        serialized_payload: dict[str, Any] = event.model_dump(mode="json")

        try:
            async with _transaction_scope(self._session_factory, session) as active_session:
                stmt = (
                    pg_insert(IngestionEventORM)
                    .values(
                        id=event.event_id,
                        source_system=event.source_system,
                        idempotency_key=event.idempotency_key,
                        conversation_id=event.conversation_id,
                        agent_id=event.agent_id,
                        event_type=event.event_type.value,
                        occurred_at=event.occurred_at_utc,
                        received_at=event.received_at_utc,
                        payload=serialized_payload,
                        payload_digest=event.payload_digest,
                        status=EventStatus.PENDING.value,
                    )
                    .on_conflict_do_nothing(index_elements=["source_system", "idempotency_key"])
                    .returning(
                        IngestionEventORM.id,
                        IngestionEventORM.status,
                        IngestionEventORM.received_at,
                    )
                )
                inserted = (await active_session.execute(stmt)).first()

                if inserted is not None:
                    outbox_row = OutboxEventORM(
                        id=outbox_id,
                        ingestion_event_id=event.event_id,
                        event_type=event.event_type.value,
                        payload=serialized_payload,
                        status=OutboxStatus.PENDING.value,
                        attempt_count=0,
                        reclaim_count=0,
                        next_attempt_at=event.received_at_utc,
                        locked_until=None,
                        lease_token=None,
                        last_error_code=None,
                    )
                    active_session.add(outbox_row)
                    await active_session.flush()
                    return IngestionReceipt(
                        event_id=inserted.id,
                        outbox_event_id=outbox_id,
                        conversation_id=event.conversation_id,
                        event_type=event.event_type,
                        payload_digest=event.payload_digest,
                        status=EventStatus(inserted.status),
                        received_at=inserted.received_at,
                        deduplicated=False,
                    )

                # Conflict on (source_system, idempotency_key): fetch committed winner.
                existing_stmt = select(IngestionEventORM).where(
                    IngestionEventORM.source_system == event.source_system,
                    IngestionEventORM.idempotency_key == event.idempotency_key,
                )
                existing = (await active_session.execute(existing_stmt)).scalar_one_or_none()
                if existing is None:
                    raise DatabaseUnavailableError(
                        "Concurrent idempotency conflict could not be resolved."
                    )

                if not hmac.compare_digest(existing.payload_digest, event.payload_digest):
                    raise IdempotencyConflictError()

                outbox_id_stmt = select(OutboxEventORM.id).where(
                    OutboxEventORM.ingestion_event_id == existing.id
                )
                existing_outbox_id = (
                    await active_session.execute(outbox_id_stmt)
                ).scalar_one_or_none()

                return IngestionReceipt(
                    event_id=existing.id,
                    outbox_event_id=existing_outbox_id,
                    conversation_id=existing.conversation_id,
                    event_type=EventType(existing.event_type),
                    payload_digest=existing.payload_digest,
                    status=EventStatus(existing.status),
                    received_at=existing.received_at,
                    deduplicated=True,
                )
        except IdempotencyConflictError:
            raise
        except (SQLAlchemyError, OSError, TimeoutError) as exc:
            raise DatabaseUnavailableError() from exc


class PostgresOutboxRepository:
    """Transaction-safe PostgreSQL outbox repository with bounded crash recovery."""

    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._session_factory = session_factory

    async def claim_batch(
        self,
        *,
        limit: int,
        now_utc: datetime,
        lease_duration_seconds: float = 30.0,
        max_lease_reclaims: int = 3,
    ) -> OutboxClaimBatch:
        """Claim due events, reclaim expired leases, and dead-letter crash-looping rows."""
        if limit < 1:
            raise InvalidOutboxTransitionError("claim limit must be >= 1.")
        if lease_duration_seconds <= 0.0:
            raise InvalidOutboxTransitionError("lease_duration_seconds must be > 0.")
        if max_lease_reclaims < 1:
            raise InvalidOutboxTransitionError("max_lease_reclaims must be >= 1.")

        utc_now = _require_utc(now_utc, field_name="now_utc")
        lease_until = utc_now + timedelta(seconds=lease_duration_seconds)

        try:
            async with self._session_factory() as session:
                async with session.begin():
                    stmt = (
                        select(OutboxEventORM)
                        .where(
                            or_(
                                and_(
                                    OutboxEventORM.status.in_(
                                        [OutboxStatus.PENDING.value, OutboxStatus.RETRYING.value]
                                    ),
                                    OutboxEventORM.next_attempt_at <= utc_now,
                                ),
                                and_(
                                    OutboxEventORM.status == OutboxStatus.PROCESSING.value,
                                    OutboxEventORM.locked_until <= utc_now,
                                ),
                            )
                        )
                        .order_by(OutboxEventORM.next_attempt_at.asc(), OutboxEventORM.created_at)
                        .limit(limit)
                        .with_for_update(skip_locked=True)
                    )
                    rows = (await session.execute(stmt)).scalars().all()
                    if not rows:
                        return OutboxClaimBatch(
                            records=(), reclaimed_count=0, dead_lettered_count=0
                        )

                    processing_ingestion_ids: list[UUID] = []
                    dead_letter_ingestion_ids: list[UUID] = []
                    claimed: list[OutboxRecord] = []
                    reclaimed_count = 0
                    dead_lettered_count = 0

                    for row in rows:
                        was_expired_lease = row.status == OutboxStatus.PROCESSING.value
                        if was_expired_lease:
                            reclaimed_count += 1
                            row.reclaim_count += 1
                            if row.reclaim_count > max_lease_reclaims:
                                row.status = OutboxStatus.DEAD_LETTER.value
                                row.locked_until = None
                                row.lease_token = None
                                row.last_error_code = _LEASE_RECLAIM_LIMIT_ERROR
                                dead_letter_ingestion_ids.append(row.ingestion_event_id)
                                dead_lettered_count += 1
                                continue

                        row.status = OutboxStatus.PROCESSING.value
                        row.locked_until = lease_until
                        row.lease_token = uuid4()
                        processing_ingestion_ids.append(row.ingestion_event_id)
                        claimed.append(_outbox_orm_to_record(row))

                    if processing_ingestion_ids:
                        await session.execute(
                            update(IngestionEventORM)
                            .where(IngestionEventORM.id.in_(processing_ingestion_ids))
                            .values(
                                status=EventStatus.PROCESSING.value,
                                updated_at=func.now(),
                            )
                        )

                    if dead_letter_ingestion_ids:
                        await session.execute(
                            update(IngestionEventORM)
                            .where(IngestionEventORM.id.in_(dead_letter_ingestion_ids))
                            .values(
                                status=EventStatus.DEAD_LETTER.value,
                                updated_at=func.now(),
                            )
                        )

                    return OutboxClaimBatch(
                        records=tuple(claimed),
                        reclaimed_count=reclaimed_count,
                        dead_lettered_count=dead_lettered_count,
                    )
        except (SQLAlchemyError, OSError, TimeoutError) as exc:
            raise DatabaseUnavailableError() from exc

    async def claim_pending_events(
        self,
        *,
        limit: int,
        now_utc: datetime,
        lease_duration_seconds: float = 30.0,
        max_lease_reclaims: int = 3,
    ) -> tuple[OutboxRecord, ...]:
        """Claim up to `limit` due outbox events without blocking concurrent workers."""
        batch = await self.claim_batch(
            limit=limit,
            now_utc=now_utc,
            lease_duration_seconds=lease_duration_seconds,
            max_lease_reclaims=max_lease_reclaims,
        )
        return batch.records

    async def renew_lease(
        self,
        *,
        outbox_id: UUID,
        lease_token: UUID,
        now_utc: datetime,
        lease_duration_seconds: float,
    ) -> datetime:
        """Extend locked_until for an active processing event owned by lease_token."""
        if lease_duration_seconds <= 0.0:
            raise InvalidOutboxTransitionError("lease_duration_seconds must be > 0.")

        utc_now = _require_utc(now_utc, field_name="now_utc")
        new_locked_until = utc_now + timedelta(seconds=lease_duration_seconds)

        try:
            async with self._session_factory() as session:
                async with session.begin():
                    stmt = (
                        select(OutboxEventORM)
                        .where(OutboxEventORM.id == outbox_id)
                        .with_for_update()
                    )
                    row = (await session.execute(stmt)).scalar_one_or_none()
                    if row is None:
                        raise InvalidOutboxTransitionError(
                            f"Outbox record '{outbox_id}' does not exist."
                        )
                    if row.status != OutboxStatus.PROCESSING.value:
                        raise InvalidOutboxTransitionError(
                            f"Cannot renew lease for outbox event in status '{row.status}'."
                        )
                    if row.lease_token != lease_token:
                        raise OutboxLeaseLostError()

                    row.locked_until = new_locked_until
                    return new_locked_until
        except (InvalidOutboxTransitionError, OutboxLeaseLostError):
            raise
        except (SQLAlchemyError, OSError, TimeoutError) as exc:
            raise DatabaseUnavailableError() from exc

    async def mark_completed(
        self,
        *,
        outbox_id: UUID,
        lease_token: UUID,
        processed_at: datetime,
    ) -> None:
        """Mark leased processing outbox event and parent ingestion event completed atomically."""
        utc_processed = _require_utc(processed_at, field_name="processed_at")
        try:
            async with self._session_factory() as session:
                async with session.begin():
                    stmt = (
                        select(OutboxEventORM)
                        .where(OutboxEventORM.id == outbox_id)
                        .with_for_update()
                    )
                    row = (await session.execute(stmt)).scalar_one_or_none()
                    if row is None:
                        raise InvalidOutboxTransitionError(
                            f"Outbox record '{outbox_id}' does not exist."
                        )
                    if row.status != OutboxStatus.PROCESSING.value:
                        raise InvalidOutboxTransitionError(
                            f"Cannot complete outbox event from status '{row.status}'."
                        )
                    if row.lease_token != lease_token:
                        raise OutboxLeaseLostError()

                    row.status = OutboxStatus.COMPLETED.value
                    row.processed_at = utc_processed
                    row.locked_until = None
                    row.lease_token = None
                    await session.execute(
                        update(IngestionEventORM)
                        .where(IngestionEventORM.id == row.ingestion_event_id)
                        .values(
                            status=EventStatus.COMPLETED.value,
                            updated_at=func.now(),
                        )
                    )
        except (InvalidOutboxTransitionError, OutboxLeaseLostError):
            raise
        except (SQLAlchemyError, OSError, TimeoutError) as exc:
            raise DatabaseUnavailableError() from exc

    async def mark_retry_or_dead_letter(
        self,
        *,
        outbox_id: UUID,
        lease_token: UUID,
        max_attempts: int,
        next_attempt_at: datetime,
        error_code: str,
    ) -> OutboxStatus:
        """Increment attempt_count and move leased processing event to RETRYING or DEAD_LETTER."""
        if max_attempts < 1:
            raise InvalidOutboxTransitionError("max_attempts must be >= 1.")

        utc_next_attempt = _require_utc(next_attempt_at, field_name="next_attempt_at")
        safe_error_code = _sanitize_error_code(error_code)

        try:
            async with self._session_factory() as session:
                async with session.begin():
                    stmt = (
                        select(OutboxEventORM)
                        .where(OutboxEventORM.id == outbox_id)
                        .with_for_update()
                    )
                    row = (await session.execute(stmt)).scalar_one_or_none()
                    if row is None:
                        raise InvalidOutboxTransitionError(
                            f"Outbox record '{outbox_id}' does not exist."
                        )
                    if row.status != OutboxStatus.PROCESSING.value:
                        raise InvalidOutboxTransitionError(
                            f"Cannot retry or dead-letter outbox event from status '{row.status}'."
                        )
                    if row.lease_token != lease_token:
                        raise OutboxLeaseLostError()

                    next_count = row.attempt_count + 1
                    row.attempt_count = next_count
                    row.last_error_code = safe_error_code
                    row.locked_until = None
                    row.lease_token = None

                    if next_count >= max_attempts:
                        new_outbox_status = OutboxStatus.DEAD_LETTER
                        new_ingestion_status = EventStatus.DEAD_LETTER
                    else:
                        new_outbox_status = OutboxStatus.RETRYING
                        new_ingestion_status = EventStatus.RETRYING
                        row.next_attempt_at = utc_next_attempt

                    row.status = new_outbox_status.value
                    await session.execute(
                        update(IngestionEventORM)
                        .where(IngestionEventORM.id == row.ingestion_event_id)
                        .values(
                            status=new_ingestion_status.value,
                            updated_at=func.now(),
                        )
                    )
                    return new_outbox_status
        except (InvalidOutboxTransitionError, OutboxLeaseLostError):
            raise
        except (SQLAlchemyError, OSError, TimeoutError) as exc:
            raise DatabaseUnavailableError() from exc

    async def get_by_ingestion_event_id(
        self,
        ingestion_event_id: UUID,
    ) -> OutboxRecord | None:
        """Fetch outbox record for a given ingestion_event_id."""
        try:
            async with self._session_factory() as session:
                stmt = select(OutboxEventORM).where(
                    OutboxEventORM.ingestion_event_id == ingestion_event_id
                )
                row = (await session.execute(stmt)).scalar_one_or_none()
                return _outbox_orm_to_record(row) if row is not None else None
        except (SQLAlchemyError, OSError, TimeoutError) as exc:
            raise DatabaseUnavailableError() from exc


class PostgresProcessingReceiptRepository:
    """Atomic idempotency receipt store preventing duplicate durable handler effects."""

    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._session_factory = session_factory

    async def record_receipt_idempotent(
        self,
        *,
        ingestion_event_id: UUID,
        outbox_event_id: UUID,
        handler_name: str,
        processed_at: datetime,
        session: AsyncSession | None = None,
    ) -> bool:
        """Insert a durable receipt once per ingestion_event_id; return False on replay."""
        utc_processed = _require_utc(processed_at, field_name="processed_at")
        clean_handler = handler_name.strip()[:128] or "default_handler"

        try:
            async with _transaction_scope(self._session_factory, session) as active_session:
                stmt = (
                    pg_insert(OutboxProcessingReceiptORM)
                    .values(
                        id=uuid4(),
                        ingestion_event_id=ingestion_event_id,
                        outbox_event_id=outbox_event_id,
                        handler_name=clean_handler,
                        processed_at=utc_processed,
                    )
                    .on_conflict_do_nothing(index_elements=["ingestion_event_id"])
                    .returning(OutboxProcessingReceiptORM.id)
                )
                inserted = (await active_session.execute(stmt)).scalar_one_or_none()
                return inserted is not None
        except (SQLAlchemyError, OSError, TimeoutError) as exc:
            raise DatabaseUnavailableError() from exc


def _conv_orm_to_aggregate(row: ConversationORM) -> ConversationAggregate:
    """Map ConversationORM row into immutable ConversationAggregate."""
    return ConversationAggregate(
        conversation_id=row.conversation_id,
        agent_id=row.agent_id,
        current_state=ConversationState(row.current_state),
        state_version=row.state_version,
        last_processed_turn_index=row.last_processed_turn_index,
        caller_verified=row.caller_verified,
        disclosure_provided=row.disclosure_provided,
        explicit_confirmation=row.explicit_confirmation,
        escalation_requested=row.escalation_requested,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def _transition_orm_to_record(
    row: ConversationStateTransitionORM,
) -> ConversationTransitionAuditRecord:
    """Map ConversationStateTransitionORM row into immutable audit record."""
    return ConversationTransitionAuditRecord(
        id=row.id,
        conversation_id=row.conversation_id,
        previous_state=ConversationState(row.previous_state) if row.previous_state else None,
        new_state=ConversationState(row.new_state),
        transition_reason_code=row.transition_reason_code,
        triggering_event_id=row.triggering_event_id,
        state_version=row.state_version,
        turn_index_snapshot=row.turn_index_snapshot,
        occurred_at=row.occurred_at,
        created_at=row.created_at,
    )


class PostgresConversationRepository:
    """Authoritative PostgreSQL repository with optimistic state_version CAS & audit trail."""

    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._session_factory = session_factory

    async def get_aggregate(
        self,
        conversation_id: str,
        *,
        session: AsyncSession | None = None,
    ) -> ConversationAggregate | None:
        """Fetch current ConversationAggregate or None if absent."""
        try:
            async with _read_session_scope(self._session_factory, session) as active_session:
                stmt = select(ConversationORM).where(
                    ConversationORM.conversation_id == conversation_id
                )
                row = (await active_session.execute(stmt)).scalar_one_or_none()
                return _conv_orm_to_aggregate(row) if row is not None else None
        except (SQLAlchemyError, OSError, TimeoutError) as exc:
            raise DatabaseUnavailableError() from exc

    async def get_transition_history(
        self,
        conversation_id: str,
        *,
        session: AsyncSession | None = None,
    ) -> tuple[ConversationTransitionAuditRecord, ...]:
        """Return immutable transition audit records ordered by state_version ascending."""
        try:
            async with _read_session_scope(self._session_factory, session) as active_session:
                stmt = (
                    select(ConversationStateTransitionORM)
                    .where(ConversationStateTransitionORM.conversation_id == conversation_id)
                    .order_by(ConversationStateTransitionORM.state_version.asc())
                )
                rows = (await active_session.execute(stmt)).scalars().all()
                return tuple(_transition_orm_to_record(row) for row in rows)
        except (SQLAlchemyError, OSError, TimeoutError) as exc:
            raise DatabaseUnavailableError() from exc

    async def _get_idempotent_replay(
        self,
        *,
        session: AsyncSession,
        conversation_id: str,
        triggering_event_id: UUID,
    ) -> ConversationTransitionOutcome | None:
        """Return existing outcome if triggering_event_id was already durably applied."""
        existing_tx = (
            await session.execute(
                select(ConversationStateTransitionORM).where(
                    ConversationStateTransitionORM.triggering_event_id == triggering_event_id
                )
            )
        ).scalar_one_or_none()
        if existing_tx is None:
            return None
        if existing_tx.conversation_id != conversation_id:
            raise IdempotencyConflictError(
                "triggering_event_id was already recorded for a different conversation."
            )
        agg_row = (
            await session.execute(
                select(ConversationORM).where(ConversationORM.conversation_id == conversation_id)
            )
        ).scalar_one()
        return ConversationTransitionOutcome(
            aggregate=_conv_orm_to_aggregate(agg_row),
            audit_record=_transition_orm_to_record(existing_tx),
            invariant_results=(),
            policy_decision=None,
            deduplicated=True,
        )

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
        """Atomically insert CREATED aggregate and initial transition audit row."""
        utc_occurred = _require_utc(occurred_at_utc, field_name="occurred_at_utc")
        clean_reason = _sanitize_error_code(transition_reason_code)

        try:
            async with _transaction_scope(self._session_factory, session) as active_session:
                replay = await self._get_idempotent_replay(
                    session=active_session,
                    conversation_id=conversation_id,
                    triggering_event_id=triggering_event_id,
                )
                if replay is not None:
                    return replay

                insert_stmt = (
                    pg_insert(ConversationORM)
                    .values(
                        conversation_id=conversation_id,
                        agent_id=agent_id,
                        current_state=ConversationState.CREATED.value,
                        state_version=1,
                        last_processed_turn_index=None,
                        caller_verified=caller_verified,
                        disclosure_provided=disclosure_provided,
                        explicit_confirmation=explicit_confirmation,
                        escalation_requested=escalation_requested,
                    )
                    .on_conflict_do_nothing(index_elements=["conversation_id"])
                    .returning(ConversationORM)
                )
                inserted_conv = (await active_session.execute(insert_stmt)).scalar_one_or_none()
                if inserted_conv is None:
                    # Re-check replay in case a concurrent worker committed triggering_event_id
                    concurrent_replay = await self._get_idempotent_replay(
                        session=active_session,
                        conversation_id=conversation_id,
                        triggering_event_id=triggering_event_id,
                    )
                    if concurrent_replay is not None:
                        return concurrent_replay
                    raise StateVersionConflictError(
                        f"Conversation '{conversation_id}' already exists."
                    )

                tx_row = ConversationStateTransitionORM(
                    id=uuid4(),
                    conversation_id=conversation_id,
                    previous_state=None,
                    new_state=ConversationState.CREATED.value,
                    transition_reason_code=clean_reason,
                    triggering_event_id=triggering_event_id,
                    state_version=1,
                    turn_index_snapshot=None,
                    occurred_at=utc_occurred,
                )
                active_session.add(tx_row)
                await active_session.flush()
                await active_session.refresh(tx_row)

                return ConversationTransitionOutcome(
                    aggregate=_conv_orm_to_aggregate(inserted_conv),
                    audit_record=_transition_orm_to_record(tx_row),
                    invariant_results=(),
                    policy_decision=None,
                    deduplicated=False,
                )
        except (IdempotencyConflictError, StateVersionConflictError):
            raise
        except (SQLAlchemyError, OSError, TimeoutError) as exc:
            raise DatabaseUnavailableError() from exc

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
        utc_occurred = _require_utc(occurred_at_utc, field_name="occurred_at_utc")
        clean_reason = _sanitize_error_code(transition_reason_code)

        try:
            async with _transaction_scope(self._session_factory, session) as active_session:
                replay = await self._get_idempotent_replay(
                    session=active_session,
                    conversation_id=conversation_id,
                    triggering_event_id=triggering_event_id,
                )
                if replay is not None:
                    return replay

                existing_row = (
                    await active_session.execute(
                        select(ConversationORM).where(
                            ConversationORM.conversation_id == conversation_id
                        )
                    )
                ).scalar_one_or_none()
                if existing_row is None:
                    raise ConversationNotFoundError(conversation_id)

                previous_state = existing_row.current_state

                cas_stmt = (
                    update(ConversationORM)
                    .where(
                        ConversationORM.conversation_id == conversation_id,
                        ConversationORM.state_version == expected_state_version,
                    )
                    .values(
                        current_state=new_state.value,
                        state_version=expected_state_version + 1,
                        last_processed_turn_index=last_processed_turn_index,
                        caller_verified=caller_verified,
                        disclosure_provided=disclosure_provided,
                        explicit_confirmation=explicit_confirmation,
                        escalation_requested=escalation_requested,
                        updated_at=func.now(),
                    )
                    .returning(ConversationORM)
                )
                updated_conv = (await active_session.execute(cas_stmt)).scalar_one_or_none()
                if updated_conv is None:
                    # If a concurrent worker committed the exact same event, treat as replay.
                    concurrent_replay = await self._get_idempotent_replay(
                        session=active_session,
                        conversation_id=conversation_id,
                        triggering_event_id=triggering_event_id,
                    )
                    if concurrent_replay is not None:
                        return concurrent_replay
                    raise StateVersionConflictError()

                tx_row = ConversationStateTransitionORM(
                    id=uuid4(),
                    conversation_id=conversation_id,
                    previous_state=previous_state,
                    new_state=new_state.value,
                    transition_reason_code=clean_reason,
                    triggering_event_id=triggering_event_id,
                    state_version=updated_conv.state_version,
                    turn_index_snapshot=last_processed_turn_index,
                    occurred_at=utc_occurred,
                )
                active_session.add(tx_row)
                await active_session.flush()
                await active_session.refresh(tx_row)

                return ConversationTransitionOutcome(
                    aggregate=_conv_orm_to_aggregate(updated_conv),
                    audit_record=_transition_orm_to_record(tx_row),
                    invariant_results=(),
                    policy_decision=None,
                    deduplicated=False,
                )
        except (
            ConversationNotFoundError,
            IdempotencyConflictError,
            StateVersionConflictError,
        ):
            raise
        except (SQLAlchemyError, OSError, TimeoutError) as exc:
            raise DatabaseUnavailableError() from exc


_GLOBAL_AUDIT_CHAIN_ID = "global"


def _audit_orm_to_record(row: AuditRecordORM) -> DurableAuditRecord:
    """Convert AuditRecordORM into immutable DurableAuditRecord domain model."""
    return DurableAuditRecord(
        audit_id=row.audit_id,
        chain_sequence=row.chain_sequence,
        event_id=row.event_id,
        conversation_id=row.conversation_id,
        ingestion_event_id=row.ingestion_event_id,
        outbox_event_id=row.outbox_event_id,
        event_type=AuditEventCategory(row.event_type),
        actor_type=AuditActorType(row.actor_type),
        actor_reference=row.actor_reference,
        action_category=row.action_category,
        decision_outcome=row.decision_outcome,
        policy_version=row.policy_version,
        policy_set_digest=row.policy_set_digest,
        reason_code=row.reason_code,
        structured_evidence=dict(row.structured_evidence),
        occurred_at=row.occurred_at.astimezone(UTC),
        recorded_at=row.recorded_at.astimezone(UTC),
        correlation_id=row.correlation_id,
        idempotency_key=row.idempotency_key,
        canonical_payload_digest=row.canonical_payload_digest,
        previous_hash=row.previous_hash,
        record_hash=row.record_hash,
    )


class PostgresAuditRepository:
    """Append-only PostgreSQL audit ledger serialized via row-locked chain head."""

    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._session_factory = session_factory

    @staticmethod
    def _resolve_existing_duplicate(
        row: AuditRecordORM,
        *,
        expected_digest: str,
    ) -> AuditWriteResult:
        if not hmac.compare_digest(row.canonical_payload_digest, expected_digest):
            raise AuditConflictError()
        return AuditWriteResult(
            record=_audit_orm_to_record(row),
            deduplicated=True,
        )

    async def _find_by_idempotency_key(
        self,
        *,
        session: AsyncSession,
        idempotency_key: str,
    ) -> AuditRecordORM | None:
        stmt = select(AuditRecordORM).where(AuditRecordORM.idempotency_key == idempotency_key)
        return (await session.execute(stmt)).scalar_one_or_none()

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
        """Atomically serialize chain-head lock, append audit row, and update head."""
        utc_occurred = _require_utc(occurred_at, field_name="occurred_at")
        utc_recorded = _require_utc(recorded_at, field_name="recorded_at")

        try:
            async with _transaction_scope(self._session_factory, session) as active_session:
                # Fast-path idempotency check before taking write lock.
                existing = await self._find_by_idempotency_key(
                    session=active_session,
                    idempotency_key=idempotency_key,
                )
                if existing is not None:
                    return self._resolve_existing_duplicate(
                        existing,
                        expected_digest=canonical_payload_digest,
                    )

                # Serialize concurrent chain writers via row lock on global chain head.
                head_stmt = (
                    select(AuditChainHeadORM)
                    .where(AuditChainHeadORM.chain_id == _GLOBAL_AUDIT_CHAIN_ID)
                    .with_for_update()
                )
                head_row = (await active_session.execute(head_stmt)).scalar_one_or_none()
                if head_row is None:
                    await active_session.execute(
                        pg_insert(AuditChainHeadORM)
                        .values(
                            chain_id=_GLOBAL_AUDIT_CHAIN_ID,
                            head_sequence=0,
                            head_hash=GENESIS_HASH,
                        )
                        .on_conflict_do_nothing(index_elements=["chain_id"])
                    )
                    head_row = (await active_session.execute(head_stmt)).scalar_one()

                # Re-check after lock acquisition so concurrent duplicates never advance head.
                locked_existing = await self._find_by_idempotency_key(
                    session=active_session,
                    idempotency_key=idempotency_key,
                )
                if locked_existing is not None:
                    return self._resolve_existing_duplicate(
                        locked_existing,
                        expected_digest=canonical_payload_digest,
                    )

                next_seq = head_row.head_sequence + 1
                previous_hash = head_row.head_hash
                record_hash = compute_audit_record_hash(
                    audit_id=audit_id,
                    chain_sequence=next_seq,
                    recorded_at=utc_recorded,
                    canonical_payload_digest=canonical_payload_digest,
                    previous_hash=previous_hash,
                )

                new_row = AuditRecordORM(
                    audit_id=audit_id,
                    chain_sequence=next_seq,
                    event_id=event_id,
                    conversation_id=conversation_id,
                    ingestion_event_id=ingestion_event_id,
                    outbox_event_id=outbox_event_id,
                    event_type=event_type.value,
                    actor_type=actor_type.value,
                    actor_reference=actor_reference,
                    action_category=action_category,
                    decision_outcome=decision_outcome,
                    policy_version=policy_version,
                    policy_set_digest=policy_set_digest,
                    reason_code=reason_code,
                    structured_evidence=dict(structured_evidence),
                    occurred_at=utc_occurred,
                    recorded_at=utc_recorded,
                    correlation_id=correlation_id,
                    idempotency_key=idempotency_key,
                    canonical_payload_digest=canonical_payload_digest,
                    previous_hash=previous_hash,
                    record_hash=record_hash,
                )
                active_session.add(new_row)
                await active_session.flush()

                await active_session.execute(
                    update(AuditChainHeadORM)
                    .where(AuditChainHeadORM.chain_id == _GLOBAL_AUDIT_CHAIN_ID)
                    .values(
                        head_sequence=next_seq,
                        head_hash=record_hash,
                        updated_at=func.now(),
                    )
                )

                return AuditWriteResult(
                    record=_audit_orm_to_record(new_row),
                    deduplicated=False,
                )
        except AuditConflictError:
            raise
        except (SQLAlchemyError, OSError, TimeoutError) as exc:
            raise DatabaseUnavailableError() from exc

    async def get_by_idempotency_key(self, idempotency_key: str) -> DurableAuditRecord | None:
        """Retrieve a persisted audit record by its idempotency key."""
        try:
            async with self._session_factory() as session:
                row = await self._find_by_idempotency_key(
                    session=session,
                    idempotency_key=idempotency_key,
                )
                return _audit_orm_to_record(row) if row is not None else None
        except (SQLAlchemyError, OSError, TimeoutError) as exc:
            raise DatabaseUnavailableError() from exc

    async def list_by_conversation_id(self, conversation_id: str) -> tuple[DurableAuditRecord, ...]:
        """Return ordered durable audit records for a conversation."""
        try:
            async with self._session_factory() as session:
                stmt = (
                    select(AuditRecordORM)
                    .where(AuditRecordORM.conversation_id == conversation_id)
                    .order_by(AuditRecordORM.chain_sequence.asc())
                )
                rows = (await session.execute(stmt)).scalars().all()
                return tuple(_audit_orm_to_record(row) for row in rows)
        except (SQLAlchemyError, OSError, TimeoutError) as exc:
            raise DatabaseUnavailableError() from exc

    async def list_by_correlation_id(self, correlation_id: str) -> tuple[DurableAuditRecord, ...]:
        """Return ordered durable audit records for a correlation identifier."""
        try:
            async with self._session_factory() as session:
                stmt = (
                    select(AuditRecordORM)
                    .where(AuditRecordORM.correlation_id == correlation_id)
                    .order_by(AuditRecordORM.chain_sequence.asc())
                )
                rows = (await session.execute(stmt)).scalars().all()
                return tuple(_audit_orm_to_record(row) for row in rows)
        except (SQLAlchemyError, OSError, TimeoutError) as exc:
            raise DatabaseUnavailableError() from exc

    async def list_chain_records(
        self,
        *,
        from_sequence: int | None = None,
        limit: int | None = None,
    ) -> tuple[DurableAuditRecord, ...]:
        """Return hash-chained audit records ordered ascending by chain_sequence."""
        try:
            async with self._session_factory() as session:
                stmt = select(AuditRecordORM).order_by(AuditRecordORM.chain_sequence.asc())
                if from_sequence is not None:
                    stmt = stmt.where(AuditRecordORM.chain_sequence >= from_sequence)
                if limit is not None:
                    stmt = stmt.limit(limit)
                rows = (await session.execute(stmt)).scalars().all()
                return tuple(_audit_orm_to_record(row) for row in rows)
        except (SQLAlchemyError, OSError, TimeoutError) as exc:
            raise DatabaseUnavailableError() from exc

    async def get_record_hash_by_sequence(self, chain_sequence: int) -> str | None:
        """Return record_hash for a given chain_sequence, or None if not present."""
        try:
            async with self._session_factory() as session:
                stmt = select(AuditRecordORM.record_hash).where(
                    AuditRecordORM.chain_sequence == chain_sequence
                )
                return (await session.execute(stmt)).scalar_one_or_none()
        except (SQLAlchemyError, OSError, TimeoutError) as exc:
            raise DatabaseUnavailableError() from exc

    async def get_chain_head(self) -> AuditChainHeadState | None:
        """Return persisted global audit_chain_head state, or None if missing."""
        try:
            async with self._session_factory() as session:
                stmt = select(AuditChainHeadORM).where(
                    AuditChainHeadORM.chain_id == _GLOBAL_AUDIT_CHAIN_ID
                )
                row = (await session.execute(stmt)).scalar_one_or_none()
                if row is None:
                    return None
                return AuditChainHeadState(
                    chain_id=row.chain_id,
                    head_sequence=row.head_sequence,
                    head_hash=row.head_hash,
                )
        except (SQLAlchemyError, OSError, TimeoutError) as exc:
            raise DatabaseUnavailableError() from exc
