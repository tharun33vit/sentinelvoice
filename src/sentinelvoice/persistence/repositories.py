"""PostgreSQL 16 repository implementations using SQLAlchemy 2 AsyncIO."""

import hmac
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import and_, func, or_, select, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from sentinelvoice.domain.errors import (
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
    ConversationORM,
    ConversationStateTransitionORM,
    IngestionEventORM,
    OutboxEventORM,
    OutboxProcessingReceiptORM,
)

_LEASE_RECLAIM_LIMIT_ERROR = "LEASE_RECLAIM_LIMIT_EXCEEDED"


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
    ) -> IngestionReceipt:
        """Atomically persist ingestion_event + outbox_event with race-safe idempotency."""
        serialized_payload: dict[str, Any] = event.model_dump(mode="json")

        try:
            async with self._session_factory() as session:
                async with session.begin():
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
                    inserted = (await session.execute(stmt)).first()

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
                        session.add(outbox_row)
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
                    existing = (await session.execute(existing_stmt)).scalar_one_or_none()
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
                        await session.execute(outbox_id_stmt)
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
    ) -> bool:
        """Insert a durable receipt once per ingestion_event_id; return False on replay."""
        utc_processed = _require_utc(processed_at, field_name="processed_at")
        clean_handler = handler_name.strip()[:128] or "default_handler"

        try:
            async with self._session_factory() as session:
                async with session.begin():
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
                    inserted = (await session.execute(stmt)).scalar_one_or_none()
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

    async def get_aggregate(self, conversation_id: str) -> ConversationAggregate | None:
        """Fetch current ConversationAggregate or None if absent."""
        try:
            async with self._session_factory() as session:
                stmt = select(ConversationORM).where(
                    ConversationORM.conversation_id == conversation_id
                )
                row = (await session.execute(stmt)).scalar_one_or_none()
                return _conv_orm_to_aggregate(row) if row is not None else None
        except (SQLAlchemyError, OSError, TimeoutError) as exc:
            raise DatabaseUnavailableError() from exc

    async def get_transition_history(
        self, conversation_id: str
    ) -> tuple[ConversationTransitionAuditRecord, ...]:
        """Return immutable transition audit records ordered by state_version ascending."""
        try:
            async with self._session_factory() as session:
                stmt = (
                    select(ConversationStateTransitionORM)
                    .where(ConversationStateTransitionORM.conversation_id == conversation_id)
                    .order_by(ConversationStateTransitionORM.state_version.asc())
                )
                rows = (await session.execute(stmt)).scalars().all()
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
    ) -> ConversationTransitionOutcome:
        """Atomically insert CREATED aggregate and initial transition audit row."""
        utc_occurred = _require_utc(occurred_at_utc, field_name="occurred_at_utc")
        clean_reason = _sanitize_error_code(transition_reason_code)

        try:
            async with self._session_factory() as session:
                async with session.begin():
                    replay = await self._get_idempotent_replay(
                        session=session,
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
                    inserted_conv = (await session.execute(insert_stmt)).scalar_one_or_none()
                    if inserted_conv is None:
                        # Re-check replay in case a concurrent worker committed triggering_event_id
                        concurrent_replay = await self._get_idempotent_replay(
                            session=session,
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
                    session.add(tx_row)
                    await session.flush()
                    await session.refresh(tx_row)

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
    ) -> ConversationTransitionOutcome:
        """Atomically advance conversation state with state_version CAS and audit history."""
        utc_occurred = _require_utc(occurred_at_utc, field_name="occurred_at_utc")
        clean_reason = _sanitize_error_code(transition_reason_code)

        try:
            async with self._session_factory() as session:
                async with session.begin():
                    replay = await self._get_idempotent_replay(
                        session=session,
                        conversation_id=conversation_id,
                        triggering_event_id=triggering_event_id,
                    )
                    if replay is not None:
                        return replay

                    existing_row = (
                        await session.execute(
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
                    updated_conv = (await session.execute(cas_stmt)).scalar_one_or_none()
                    if updated_conv is None:
                        # If a concurrent worker committed the exact same event, treat as replay.
                        concurrent_replay = await self._get_idempotent_replay(
                            session=session,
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
                    session.add(tx_row)
                    await session.flush()
                    await session.refresh(tx_row)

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
