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
    DatabaseUnavailableError,
    IdempotencyConflictError,
    InvalidOutboxTransitionError,
    OutboxLeaseLostError,
    PermanentValidationError,
)
from sentinelvoice.domain.models import (
    EventStatus,
    EventType,
    IngestionReceipt,
    NormalizedConversationEvent,
    OutboxRecord,
    OutboxStatus,
)
from sentinelvoice.persistence.models import IngestionEventORM, OutboxEventORM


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
    """Transaction-safe PostgreSQL outbox repository with lease ownership & recovery."""

    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._session_factory = session_factory

    async def claim_pending_events(
        self,
        *,
        limit: int,
        now_utc: datetime,
        lease_duration_seconds: float = 30.0,
    ) -> tuple[OutboxRecord, ...]:
        """Claim due pending/retrying or lease-expired events with FOR UPDATE SKIP LOCKED."""
        if limit < 1:
            raise InvalidOutboxTransitionError("claim limit must be >= 1.")
        if lease_duration_seconds <= 0.0:
            raise InvalidOutboxTransitionError("lease_duration_seconds must be > 0.")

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
                        return ()

                    ingestion_ids = [row.ingestion_event_id for row in rows]
                    claimed: list[OutboxRecord] = []

                    for row in rows:
                        new_token = uuid4()
                        row.status = OutboxStatus.PROCESSING.value
                        row.locked_until = lease_until
                        row.lease_token = new_token
                        claimed.append(_outbox_orm_to_record(row))

                    await session.execute(
                        update(IngestionEventORM)
                        .where(IngestionEventORM.id.in_(ingestion_ids))
                        .values(
                            status=EventStatus.PROCESSING.value,
                            updated_at=func.now(),
                        )
                    )
                    return tuple(claimed)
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
