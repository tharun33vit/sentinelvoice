"""PostgreSQL integration and concurrency tests for atomic outbox processing receipts."""

from __future__ import annotations

import asyncio
import os
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from alembic import command
from alembic.config import Config
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from sentinelvoice.audit import AuditTrailService
from sentinelvoice.config.settings import Settings
from sentinelvoice.domain.errors import DatabaseUnavailableError
from sentinelvoice.domain.models import EventType, OutboxRecord, OutboxStatus
from sentinelvoice.ingestion.interfaces import RawConversationPayload
from sentinelvoice.invariant_engine import (
    ConversationOutboxHandler,
    ConversationState,
    ConversationStateService,
)
from sentinelvoice.normalization.normalizer import DeterministicEventNormalizer
from sentinelvoice.persistence.engine import build_async_engine, build_session_factory
from sentinelvoice.persistence.models import (
    AuditRecordORM,
    ConversationORM,
    ConversationStateTransitionORM,
    OutboxProcessingReceiptORM,
)
from sentinelvoice.persistence.repositories import (
    PostgresAuditRepository,
    PostgresConversationRepository,
    PostgresIngestionRepository,
    PostgresOutboxRepository,
    PostgresProcessingReceiptRepository,
)
from sentinelvoice.persistence.uow import PostgresUnitOfWork
from sentinelvoice.policy_engine import (
    DeterministicSafetyPolicyEvaluator,
    build_default_policy_registry,
)
from sentinelvoice.processing.worker import OutboxWorker, OutboxWorkerConfig, RetryableHandlerError

_REPO_ROOT = Path(__file__).resolve().parents[2]


def _get_test_db_url() -> str:
    url = os.environ.get("SENTINELVOICE_TEST_DATABASE_URL", "").strip()
    if not url:
        pytest.skip(
            "PostgreSQL integration tests skipped: SENTINELVOICE_TEST_DATABASE_URL is not set."
        )
    return url


def _run_alembic(db_url: str, action: str, revision: str) -> None:
    cfg = Config(str(_REPO_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(_REPO_ROOT / "alembic"))
    cfg.cmd_opts = type("CmdOpts", (), {"x": [f"db_url={db_url}"]})()
    if action == "upgrade":
        command.upgrade(cfg, revision)
    elif action == "downgrade":
        command.downgrade(cfg, revision)


@pytest_asyncio.fixture
async def pg_engine() -> AsyncIterator[AsyncEngine]:
    """Provision a clean migrated PostgreSQL database schema for each test."""
    db_url = _get_test_db_url()
    settings = Settings(_env_file=None, env="test", database_url=db_url)
    check_engine = build_async_engine(settings)

    try:
        async with check_engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
    except Exception as exc:  # pragma: no cover - environment gate
        pytest.skip(f"PostgreSQL instance unreachable: {type(exc).__name__}")
    finally:
        await check_engine.dispose()

    await asyncio.to_thread(_run_alembic, db_url, "downgrade", "base")
    await asyncio.to_thread(_run_alembic, db_url, "upgrade", "head")

    engine = build_async_engine(settings)
    try:
        yield engine
    finally:
        await engine.dispose()


async def _seed_ingestion_and_outbox(
    *,
    ing_repo: PostgresIngestionRepository,
    outbox_repo: PostgresOutboxRepository,
    conversation_id: str,
    now_utc: datetime,
) -> tuple[UUID, UUID, OutboxRecord]:
    raw = RawConversationPayload.model_validate(
        {
            "source_system": "pg-receipt-test",
            "conversation_id": conversation_id,
            "agent_id": "agent-receipt-1",
            "event_type": "conversation.started",
            "occurred_at": now_utc.isoformat(),
            "turns": [
                {
                    "turn_index": 0,
                    "speaker": "caller",
                    "text": "Start conversation for receipt verification.",
                    "timestamp_utc": now_utc.isoformat(),
                }
            ],
        }
    )
    normalizer = DeterministicEventNormalizer()
    normalized = normalizer.normalize(
        event_id=uuid4(),
        idempotency_key=f"rcpt-{uuid4().hex}",
        payload_digest=normalizer.compute_canonical_digest(raw),
        received_at_utc=now_utc,
        raw=raw,
    )
    receipt = await ing_repo.persist_event_and_outbox(event=normalized, outbox_id=uuid4())
    claimed = await outbox_repo.claim_batch(limit=1, now_utc=now_utc)
    assert len(claimed.records) == 1
    record = claimed.records[0]
    assert receipt.outbox_event_id == record.id
    return receipt.event_id, record.id, record


@pytest.mark.integration
@pytest.mark.postgres
async def test_receipt_repository_caller_owned_session_commit_and_rollback(
    pg_engine: AsyncEngine,
) -> None:
    """Caller-owned session commits or rolls back receipt without repo owning TX lifecycle."""
    sf = build_session_factory(pg_engine)
    ing_repo = PostgresIngestionRepository(sf)
    outbox_repo = PostgresOutboxRepository(sf)
    receipt_repo = PostgresProcessingReceiptRepository(sf)
    uow = PostgresUnitOfWork(sf)
    now = datetime(2026, 12, 4, 14, 0, 0, tzinfo=UTC)

    ev_id, outbox_id, _ = await _seed_ingestion_and_outbox(
        ing_repo=ing_repo,
        outbox_repo=outbox_repo,
        conversation_id=f"conv-caller-sess-{uuid4().hex[:8]}",
        now_utc=now,
    )

    # 1) Caller rolls back AFTER record_receipt_idempotent(..., session=session) returns
    with pytest.raises(RuntimeError, match="force caller rollback"):
        async with uow.transaction() as session:
            created = await receipt_repo.record_receipt_idempotent(
                ingestion_event_id=ev_id,
                outbox_event_id=outbox_id,
                handler_name="caller_session_test",
                processed_at=now,
                session=session,
            )
            assert created is True
            assert session.in_transaction() is True
            raise RuntimeError("force caller rollback")

    async with sf() as verify_session:
        count_after_rb = (
            await verify_session.execute(
                select(func.count()).select_from(OutboxProcessingReceiptORM)
            )
        ).scalar_one()
        assert count_after_rb == 0

    # 2) Caller commits cleanly with shared session
    async with uow.transaction() as session:
        created_commit = await receipt_repo.record_receipt_idempotent(
            ingestion_event_id=ev_id,
            outbox_event_id=outbox_id,
            handler_name="caller_session_test",
            processed_at=now,
            session=session,
        )
        assert created_commit is True

    async with sf() as verify_session:
        count_after_commit = (
            await verify_session.execute(
                select(func.count()).select_from(OutboxProcessingReceiptORM)
            )
        ).scalar_one()
        assert count_after_commit == 1


@pytest.mark.integration
@pytest.mark.postgres
async def test_postgres_atomic_rollback_on_receipt_or_audit_failure(
    pg_engine: AsyncEngine,
) -> None:
    """Receipt failure rolls back business/audit writes, and audit failure leaves no receipt."""
    sf = build_session_factory(pg_engine)
    ing_repo = PostgresIngestionRepository(sf)
    outbox_repo = PostgresOutboxRepository(sf)
    conv_repo = PostgresConversationRepository(sf)
    audit_repo = PostgresAuditRepository(sf)
    real_receipt_repo = PostgresProcessingReceiptRepository(sf)
    uow = PostgresUnitOfWork(sf)
    policy = DeterministicSafetyPolicyEvaluator(build_default_policy_registry("v1.0.0"))
    now = datetime(2026, 12, 4, 14, 5, 0, tzinfo=UTC)

    # Case 1: Receipt write raises -> business state + audit must both roll back
    conv_a = f"conv-pg-rb-rcpt-{uuid4().hex[:8]}"
    _, _, rec_a = await _seed_ingestion_and_outbox(
        ing_repo=ing_repo,
        outbox_repo=outbox_repo,
        conversation_id=conv_a,
        now_utc=now,
    )

    class _FailingReceiptRepo:
        async def record_receipt_idempotent(
            self,
            *,
            ingestion_event_id: UUID,
            outbox_event_id: UUID,
            handler_name: str,
            processed_at: datetime,
            session: AsyncSession | None = None,
        ) -> bool:
            _ = (ingestion_event_id, outbox_event_id, handler_name, processed_at, session)
            raise DatabaseUnavailableError("simulated receipt persistence failure")

    audit_svc = AuditTrailService(repository=audit_repo)
    conv_svc = ConversationStateService(
        repository=conv_repo,
        policy_evaluator=policy,
        audit_service=audit_svc,
        unit_of_work=uow,
    )
    failing_receipt_handler = ConversationOutboxHandler(
        conv_svc,
        receipt_repository=_FailingReceiptRepo(),  # type: ignore[arg-type]
        unit_of_work=uow,
    )
    with pytest.raises(RetryableHandlerError):
        await failing_receipt_handler.handle(rec_a)

    async with sf() as session:
        assert (
            await session.execute(
                select(func.count())
                .select_from(ConversationORM)
                .where(ConversationORM.conversation_id == conv_a)
            )
        ).scalar_one() == 0
        assert (
            await session.execute(
                select(func.count())
                .select_from(ConversationStateTransitionORM)
                .where(ConversationStateTransitionORM.conversation_id == conv_a)
            )
        ).scalar_one() == 0
        assert (
            await session.execute(
                select(func.count())
                .select_from(AuditRecordORM)
                .where(AuditRecordORM.conversation_id == conv_a)
            )
        ).scalar_one() == 0
        assert (
            await session.execute(select(func.count()).select_from(OutboxProcessingReceiptORM))
        ).scalar_one() == 0

    # Case 2: Audit write raises -> no business transition and no receipt committed
    conv_b = f"conv-pg-rb-audit-{uuid4().hex[:8]}"
    _, _, rec_b = await _seed_ingestion_and_outbox(
        ing_repo=ing_repo,
        outbox_repo=outbox_repo,
        conversation_id=conv_b,
        now_utc=now,
    )

    class _FailingAuditRepo:
        async def append_audit_record(self, **kwargs: Any) -> Any:
            _ = kwargs
            raise DatabaseUnavailableError("simulated audit persistence failure")

        async def get_by_idempotency_key(self, idempotency_key: str) -> None:
            _ = idempotency_key
            return None

        async def list_by_conversation_id(self, conversation_id: str) -> tuple[()]:
            _ = conversation_id
            return ()

        async def list_by_correlation_id(self, correlation_id: str) -> tuple[()]:
            _ = correlation_id
            return ()

        async def list_chain_records(
            self, *, from_sequence: int | None = None, limit: int | None = None
        ) -> tuple[()]:
            _ = (from_sequence, limit)
            return ()

        async def get_record_hash_by_sequence(self, chain_sequence: int) -> None:
            _ = chain_sequence
            return None

    conv_svc_fail_audit = ConversationStateService(
        repository=conv_repo,
        policy_evaluator=policy,
        audit_service=AuditTrailService(repository=_FailingAuditRepo()),  # type: ignore[arg-type]
        unit_of_work=uow,
    )
    failing_audit_handler = ConversationOutboxHandler(
        conv_svc_fail_audit,
        receipt_repository=real_receipt_repo,
        unit_of_work=uow,
    )
    with pytest.raises(RetryableHandlerError):
        await failing_audit_handler.handle(rec_b)

    async with sf() as session:
        assert (
            await session.execute(
                select(func.count())
                .select_from(ConversationORM)
                .where(ConversationORM.conversation_id == conv_b)
            )
        ).scalar_one() == 0
        assert (
            await session.execute(select(func.count()).select_from(OutboxProcessingReceiptORM))
        ).scalar_one() == 0


@pytest.mark.integration
@pytest.mark.postgres
async def test_postgres_recovery_when_handler_commits_but_mark_completed_fails(
    pg_engine: AsyncEngine,
) -> None:
    """Crash after business+audit+receipt commit recovers cleanly without duplicate side effects."""
    sf = build_session_factory(pg_engine)
    ing_repo = PostgresIngestionRepository(sf)
    conv_repo = PostgresConversationRepository(sf)
    audit_repo = PostgresAuditRepository(sf)
    receipt_repo = PostgresProcessingReceiptRepository(sf)
    uow = PostgresUnitOfWork(sf)
    audit_svc = AuditTrailService(repository=audit_repo)
    conv_svc = ConversationStateService(
        repository=conv_repo,
        policy_evaluator=DeterministicSafetyPolicyEvaluator(
            build_default_policy_registry("v1.0.0")
        ),
        audit_service=audit_svc,
        unit_of_work=uow,
    )
    handler = ConversationOutboxHandler(
        conv_svc,
        receipt_repository=receipt_repo,
        unit_of_work=uow,
    )

    class _FailFirstCompleteOutboxRepo(PostgresOutboxRepository):
        def __init__(self, session_factory: Any) -> None:
            super().__init__(session_factory)
            self.fail_once = True

        async def mark_completed(
            self,
            *,
            outbox_id: UUID,
            lease_token: UUID,
            processed_at: datetime,
        ) -> None:
            if self.fail_once:
                self.fail_once = False
                raise DatabaseUnavailableError("simulated crash before mark_completed")
            await super().mark_completed(
                outbox_id=outbox_id,
                lease_token=lease_token,
                processed_at=processed_at,
            )

    outbox_repo = _FailFirstCompleteOutboxRepo(sf)
    current_time = datetime(2026, 12, 4, 14, 10, 0, tzinfo=UTC)
    conv_id = f"conv-recover-{uuid4().hex[:8]}"

    raw = RawConversationPayload.model_validate(
        {
            "source_system": "pg-recover-test",
            "conversation_id": conv_id,
            "agent_id": "agent-recover-1",
            "event_type": "conversation.started",
            "occurred_at": current_time.isoformat(),
            "turns": [
                {
                    "turn_index": 0,
                    "speaker": "caller",
                    "text": "Recover cleanly after completion failure.",
                    "timestamp_utc": current_time.isoformat(),
                }
            ],
        }
    )
    normalizer = DeterministicEventNormalizer()
    normalized = normalizer.normalize(
        event_id=uuid4(),
        idempotency_key=f"rec-{uuid4().hex}",
        payload_digest=normalizer.compute_canonical_digest(raw),
        received_at_utc=current_time,
        raw=raw,
    )
    await ing_repo.persist_event_and_outbox(event=normalized, outbox_id=uuid4())

    worker = OutboxWorker(
        outbox_repository=outbox_repo,
        handler=handler,
        config=OutboxWorkerConfig(
            batch_size=5,
            poll_interval_seconds=0.05,
            max_concurrency=2,
            lease_duration_seconds=5.0,
            heartbeat_interval_seconds=1.0,
            max_lease_reclaims=3,
            max_retry_attempts=3,
            retry_backoff_base_seconds=0.5,
            handler_timeout_seconds=5.0,
        ),
        clock=lambda: current_time,
        audit_service=audit_svc,
    )

    # Pass 1: handler commits conversation + audit + receipt, mark_completed fails
    assert await worker.run_once_and_drain() == 1
    outbox_mid = await outbox_repo.get_by_ingestion_event_id(normalized.event_id)
    assert outbox_mid is not None
    assert outbox_mid.status == OutboxStatus.PROCESSING

    # Advance clock past lease expiration -> Pass 2 reclaims, replays idempotently, marks completed
    current_time = current_time + timedelta(seconds=10)
    assert await worker.run_once_and_drain() == 1
    outbox_final = await outbox_repo.get_by_ingestion_event_id(normalized.event_id)
    assert outbox_final is not None
    assert outbox_final.status == OutboxStatus.COMPLETED

    async with sf() as session:
        agg = await conv_repo.get_aggregate(conv_id)
        history = await conv_repo.get_transition_history(conv_id)
        receipts = (
            (
                await session.execute(
                    select(OutboxProcessingReceiptORM).where(
                        OutboxProcessingReceiptORM.ingestion_event_id == normalized.event_id
                    )
                )
            )
            .scalars()
            .all()
        )
    assert agg is not None
    assert agg.current_state == ConversationState.ACTIVE
    assert agg.state_version == 2
    assert len(history) == 2
    assert len(receipts) == 1
    assert (await audit_svc.verify_chain()).valid is True


@pytest.mark.integration
@pytest.mark.postgres
async def test_concurrent_duplicate_receipt_attempts_yield_single_row(
    pg_engine: AsyncEngine,
) -> None:
    """Concurrent receipt insertions for one ingestion_event_id produce exactly one row."""
    sf = build_session_factory(pg_engine)
    ing_repo = PostgresIngestionRepository(sf)
    outbox_repo = PostgresOutboxRepository(sf)
    receipt_repo = PostgresProcessingReceiptRepository(sf)
    uow = PostgresUnitOfWork(sf)
    now = datetime(2026, 12, 4, 14, 15, 0, tzinfo=UTC)

    ev_id, outbox_id, _ = await _seed_ingestion_and_outbox(
        ing_repo=ing_repo,
        outbox_repo=outbox_repo,
        conversation_id=f"conv-conc-rcpt-{uuid4().hex[:8]}",
        now_utc=now,
    )

    async def _attempt() -> bool:
        async with uow.transaction() as session:
            return await receipt_repo.record_receipt_idempotent(
                ingestion_event_id=ev_id,
                outbox_event_id=outbox_id,
                handler_name="concurrent_handler",
                processed_at=now,
                session=session,
            )

    results = await asyncio.gather(*(_attempt() for _ in range(8)))
    assert sum(1 for created in results if created) == 1
    assert sum(1 for created in results if not created) == 7

    async with sf() as session:
        count = (
            await session.execute(
                select(func.count())
                .select_from(OutboxProcessingReceiptORM)
                .where(OutboxProcessingReceiptORM.ingestion_event_id == ev_id)
            )
        ).scalar_one()
        assert count == 1
        _ = EventType.CONVERSATION_STARTED
