"""Real PostgreSQL 16 integration tests for migrations, ingestion, and outbox."""

import asyncio
import os
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from alembic import command
from alembic.config import Config
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from sentinelvoice.config.settings import Settings
from sentinelvoice.domain.errors import (
    DatabaseUnavailableError,
    IdempotencyConflictError,
    InvalidOutboxTransitionError,
    OutboxLeaseLostError,
    PermanentHandlerError,
    RetryableHandlerError,
)
from sentinelvoice.domain.models import EventType, OutboxRecord, OutboxStatus
from sentinelvoice.main import create_app
from sentinelvoice.normalization.normalizer import DeterministicEventNormalizer
from sentinelvoice.observability.metrics import InMemoryMetricsRecorder
from sentinelvoice.persistence.engine import build_async_engine, build_session_factory
from sentinelvoice.persistence.models import (
    IngestionEventORM,
    OutboxEventORM,
    OutboxProcessingReceiptORM,
)
from sentinelvoice.persistence.repositories import (
    PostgresIngestionRepository,
    PostgresOutboxRepository,
    PostgresProcessingReceiptRepository,
)
from sentinelvoice.processing.worker import OutboxWorker, OutboxWorkerConfig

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
    """Provision clean migrated schema on real PostgreSQL for each test."""
    db_url = _get_test_db_url()
    settings = Settings(
        _env_file=None,
        env="test",
        database_url=db_url,
        api_auth_enabled=False,
    )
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


@pytest.mark.integration
@pytest.mark.postgres
async def test_migration_upgrade_and_downgrade(pg_engine: AsyncEngine) -> None:
    """Alembic upgrade/downgrade cleanly transitions between base, 0001, 0002, and 0003."""
    db_url = _get_test_db_url()
    async with pg_engine.connect() as conn:
        cols_0003 = (
            (
                await conn.execute(
                    text(
                        "SELECT column_name FROM information_schema.columns "
                        "WHERE table_schema = 'public' AND table_name = 'outbox_events'"
                    )
                )
            )
            .scalars()
            .all()
        )
        assert {"locked_until", "lease_token", "last_error_code", "reclaim_count"} <= set(cols_0003)
        tables_0003 = (
            (
                await conn.execute(
                    text(
                        "SELECT tablename FROM pg_tables "
                        "WHERE schemaname = 'public' ORDER BY tablename"
                    )
                )
            )
            .scalars()
            .all()
        )
        assert "outbox_processing_receipts" in tables_0003

    await pg_engine.dispose()
    await asyncio.to_thread(_run_alembic, db_url, "downgrade", "0002_outbox_lease_checks")
    async with pg_engine.connect() as conn:
        cols_0002 = (
            (
                await conn.execute(
                    text(
                        "SELECT column_name FROM information_schema.columns "
                        "WHERE table_schema = 'public' AND table_name = 'outbox_events'"
                    )
                )
            )
            .scalars()
            .all()
        )
        assert {"locked_until", "lease_token", "last_error_code"} <= set(cols_0002)
        assert "reclaim_count" not in cols_0002

    await pg_engine.dispose()
    await asyncio.to_thread(_run_alembic, db_url, "downgrade", "0001_initial_ingestion")
    async with pg_engine.connect() as conn:
        cols_0001 = (
            (
                await conn.execute(
                    text(
                        "SELECT column_name FROM information_schema.columns "
                        "WHERE table_schema = 'public' AND table_name = 'outbox_events'"
                    )
                )
            )
            .scalars()
            .all()
        )
        assert "locked_until" not in cols_0001
        assert "lease_token" not in cols_0001
        assert "last_error_code" not in cols_0001

    await pg_engine.dispose()
    await asyncio.to_thread(_run_alembic, db_url, "upgrade", "head")
    async with pg_engine.connect() as conn:
        cols_reupgraded = (
            (
                await conn.execute(
                    text(
                        "SELECT column_name FROM information_schema.columns "
                        "WHERE table_schema = 'public' AND table_name = 'outbox_events'"
                    )
                )
            )
            .scalars()
            .all()
        )
        assert {"locked_until", "lease_token", "last_error_code"} <= set(cols_reupgraded)

    await pg_engine.dispose()
    await asyncio.to_thread(_run_alembic, db_url, "downgrade", "base")
    async with pg_engine.connect() as conn:
        tables_after = (
            (
                await conn.execute(
                    text(
                        "SELECT tablename FROM pg_tables "
                        "WHERE schemaname = 'public' ORDER BY tablename"
                    )
                )
            )
            .scalars()
            .all()
        )
        assert "ingestion_events" not in tables_after
        assert "outbox_events" not in tables_after

    await pg_engine.dispose()
    await asyncio.to_thread(_run_alembic, db_url, "upgrade", "head")
    async with pg_engine.connect() as conn:
        tables_restored = (
            (
                await conn.execute(
                    text(
                        "SELECT tablename FROM pg_tables "
                        "WHERE schemaname = 'public' ORDER BY tablename"
                    )
                )
            )
            .scalars()
            .all()
        )
        assert "ingestion_events" in tables_restored
        assert "outbox_events" in tables_restored


@pytest.mark.integration
@pytest.mark.postgres
async def test_atomic_ingestion_replay_and_conflict(pg_engine: AsyncEngine) -> None:
    """POST /v1/events persists ingestion + outbox atomically, replays 200, conflicts 409."""
    db_url = _get_test_db_url()
    settings = Settings(
        _env_file=None,
        env="test",
        database_url=db_url,
        api_auth_enabled=False,
    )
    session_factory: async_sessionmaker[AsyncSession] = build_session_factory(pg_engine)
    from sentinelvoice.audit import AuditTrailService
    from sentinelvoice.ingestion.service import EventIngestionService
    from sentinelvoice.normalization.normalizer import DeterministicEventNormalizer
    from sentinelvoice.persistence import (
        PostgresAuditRepository,
        PostgresIngestionRepository,
        PostgresUnitOfWork,
    )

    ing_repo = PostgresIngestionRepository(session_factory)
    app = create_app(
        settings=settings,
        ingestion_repository=ing_repo,
        ingestion_service=EventIngestionService(
            normalizer=DeterministicEventNormalizer(),
            repository=ing_repo,
            max_transcript_turns=settings.max_transcript_turns,
            audit_service=AuditTrailService(repository=PostgresAuditRepository(session_factory)),
            unit_of_work=PostgresUnitOfWork(session_factory),
        ),
    )

    payload = {
        "source_system": "voice-pg-test",
        "conversation_id": "conv-pg-100",
        "agent_id": "agent-pg-1",
        "event_type": "conversation.completed",
        "occurred_at": "2026-12-04T05:00:00Z",
        "turns": [
            {
                "turn_index": 0,
                "speaker": "caller",
                "text": "Please confirm my fee of $25.00.",
                "timestamp_utc": "2026-12-04T05:00:00Z",
            }
        ],
    }

    transport = ASGITransport(app=app)
    try:
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            res1 = await client.post(
                "/v1/events",
                headers={"X-Idempotency-Key": "pg-idem-1"},
                json=payload,
            )
            assert res1.status_code == 202
            body1 = res1.json()
            assert body1["deduplicated"] is False

            res2 = await client.post(
                "/v1/events",
                headers={"X-Idempotency-Key": "pg-idem-1"},
                json=payload,
            )
            assert res2.status_code == 200
            body2 = res2.json()
            assert body2["deduplicated"] is True
            assert body2["event_id"] == body1["event_id"]

            altered = dict(payload)
            altered["agent_id"] = "agent-pg-2"
            res3 = await client.post(
                "/v1/events",
                headers={"X-Idempotency-Key": "pg-idem-1"},
                json=altered,
            )
            assert res3.status_code == 409
    finally:
        if app.state.db_engine is not None:
            await app.state.db_engine.dispose()

    async with session_factory() as session:
        ing_count = (
            await session.execute(select(func.count()).select_from(IngestionEventORM))
        ).scalar_one()
        out_count = (
            await session.execute(select(func.count()).select_from(OutboxEventORM))
        ).scalar_one()
        assert ing_count == 1
        assert out_count == 1


@pytest.mark.integration
@pytest.mark.postgres
async def test_atomic_rollback_and_db_uniqueness_constraints(pg_engine: AsyncEngine) -> None:
    """Verify PostgreSQL unique constraint enforcement and atomic transaction rollback."""
    session_factory = build_session_factory(pg_engine)
    now = datetime.now(UTC)

    # 1. Simulate failed transaction after inserting ingestion_events: nothing must persist.
    with pytest.raises(RuntimeError, match="simulated_outbox_crash"):
        async with session_factory() as session:
            async with session.begin():
                session.add(
                    IngestionEventORM(
                        id=uuid4(),
                        source_system="rollback-src",
                        idempotency_key="rollback-key",
                        conversation_id="conv-rb",
                        agent_id="agent-rb",
                        event_type=EventType.CONVERSATION_TURN.value,
                        occurred_at=now,
                        received_at=now,
                        payload={"sample": True},
                        payload_digest="a" * 64,
                        status="pending",
                    )
                )
                raise RuntimeError("simulated_outbox_crash")

    async with session_factory() as session:
        count = (
            await session.execute(
                select(func.count())
                .select_from(IngestionEventORM)
                .where(IngestionEventORM.idempotency_key == "rollback-key")
            )
        ).scalar_one()
        assert count == 0

    # 2. Direct duplicate INSERT without ON CONFLICT raises IntegrityError.
    first_id = uuid4()
    async with session_factory() as session:
        async with session.begin():
            session.add(
                IngestionEventORM(
                    id=first_id,
                    source_system="uniq-src",
                    idempotency_key="uniq-key",
                    conversation_id="conv-u",
                    agent_id="agent-u",
                    event_type=EventType.CONVERSATION_TURN.value,
                    occurred_at=now,
                    received_at=now,
                    payload={"sample": True},
                    payload_digest="b" * 64,
                    status="pending",
                )
            )

    with pytest.raises(IntegrityError):
        async with session_factory() as session:
            async with session.begin():
                session.add(
                    IngestionEventORM(
                        id=uuid4(),
                        source_system="uniq-src",
                        idempotency_key="uniq-key",
                        conversation_id="conv-u",
                        agent_id="agent-u",
                        event_type=EventType.CONVERSATION_TURN.value,
                        occurred_at=now,
                        received_at=now,
                        payload={"sample": True},
                        payload_digest="b" * 64,
                        status="pending",
                    )
                )


@pytest.mark.integration
@pytest.mark.postgres
async def test_outbox_claim_retry_and_completion_transitions(pg_engine: AsyncEngine) -> None:
    """Verify transactional outbox claim, retry/dead-letter, and completion transitions."""
    session_factory = build_session_factory(pg_engine)
    ing_repo = PostgresIngestionRepository(session_factory)
    outbox_repo = PostgresOutboxRepository(session_factory)
    normalizer = DeterministicEventNormalizer()

    from sentinelvoice.ingestion.interfaces import RawConversationPayload

    raw = RawConversationPayload.model_validate(
        {
            "source_system": "outbox-src",
            "conversation_id": "conv-ob-1",
            "agent_id": "agent-ob-1",
            "event_type": "conversation.started",
            "occurred_at": "2026-12-04T05:00:00Z",
            "turns": [
                {
                    "turn_index": 0,
                    "speaker": "system",
                    "text": "Call started.",
                    "timestamp_utc": "2026-12-04T05:00:00Z",
                }
            ],
        }
    )
    digest = normalizer.compute_canonical_digest(raw)
    now = datetime.now(UTC)
    event = normalizer.normalize(
        event_id=uuid4(),
        idempotency_key="ob-key-1",
        payload_digest=digest,
        received_at_utc=now,
        raw=raw,
    )
    receipt = await ing_repo.persist_event_and_outbox(event=event, outbox_id=uuid4())

    claimed = await outbox_repo.claim_pending_events(
        limit=10,
        now_utc=now + timedelta(seconds=1),
        lease_duration_seconds=30.0,
    )
    assert len(claimed) == 1
    assert claimed[0].ingestion_event_id == receipt.event_id
    assert claimed[0].status == OutboxStatus.PROCESSING
    assert claimed[0].lease_token is not None
    assert claimed[0].locked_until == now + timedelta(seconds=31)

    retry_at = now + timedelta(seconds=10)
    retry_status = await outbox_repo.mark_retry_or_dead_letter(
        outbox_id=claimed[0].id,
        lease_token=claimed[0].lease_token,
        max_attempts=3,
        next_attempt_at=retry_at,
        error_code="TRANSIENT_SIMULATED",
    )
    assert retry_status == OutboxStatus.RETRYING

    # Future next_attempt_at prevents premature claiming
    premature = await outbox_repo.claim_pending_events(
        limit=10,
        now_utc=now + timedelta(seconds=5),
        lease_duration_seconds=30.0,
    )
    assert premature == ()

    reclaimed = await outbox_repo.claim_pending_events(
        limit=10,
        now_utc=now + timedelta(seconds=11),
        lease_duration_seconds=30.0,
    )
    assert len(reclaimed) == 1
    assert reclaimed[0].attempt_count == 1
    assert reclaimed[0].last_error_code == "TRANSIENT_SIMULATED"
    assert reclaimed[0].lease_token is not None

    await outbox_repo.mark_completed(
        outbox_id=reclaimed[0].id,
        lease_token=reclaimed[0].lease_token,
        processed_at=datetime.now(UTC),
    )

    stored = await outbox_repo.get_by_ingestion_event_id(receipt.event_id)
    assert stored is not None
    assert stored.status == OutboxStatus.COMPLETED
    assert stored.processed_at is not None
    assert stored.locked_until is None
    assert stored.lease_token is None

    # Completed event cannot be reclaimed
    after_complete = await outbox_repo.claim_pending_events(
        limit=10,
        now_utc=now + timedelta(seconds=60),
        lease_duration_seconds=30.0,
    )
    assert after_complete == ()


@pytest.mark.integration
@pytest.mark.postgres
async def test_postgres_connection_failure_raises_database_unavailable() -> None:
    """Unreachable PostgreSQL raises DatabaseUnavailableError without leaking credentials."""
    bad_settings = Settings(
        _env_file=None,
        env="test",
        database_url="postgresql+asyncpg://user:secret@127.0.0.1:59999/nonexistent",
        db_connect_timeout_seconds=0.5,
    )
    engine = build_async_engine(bad_settings)
    repo = PostgresIngestionRepository(build_session_factory(engine))
    assert await repo.ping() is False

    from sentinelvoice.ingestion.interfaces import RawConversationPayload

    raw = RawConversationPayload.model_validate(
        {
            "source_system": "fail-src",
            "conversation_id": "conv-fail",
            "agent_id": "agent-fail",
            "event_type": "conversation.turn",
            "occurred_at": "2026-12-04T05:00:00Z",
            "turns": [
                {
                    "turn_index": 0,
                    "speaker": "caller",
                    "text": "Hi",
                    "timestamp_utc": "2026-12-04T05:00:00Z",
                }
            ],
        }
    )
    normalizer = DeterministicEventNormalizer()
    event = normalizer.normalize(
        event_id=uuid4(),
        idempotency_key="fail-key",
        payload_digest=normalizer.compute_canonical_digest(raw),
        received_at_utc=datetime.now(UTC),
        raw=raw,
    )
    with pytest.raises(DatabaseUnavailableError) as exc_info:
        await repo.persist_event_and_outbox(event=event, outbox_id=uuid4())
    assert "secret" not in str(exc_info.value)
    await engine.dispose()
    _ = IdempotencyConflictError  # keep symbol usage explicit


@pytest.mark.integration
@pytest.mark.postgres
async def test_outbox_lease_expiration_reclamation_and_stale_worker_fencing(
    pg_engine: AsyncEngine,
) -> None:
    """Expired leases reclaim with a new token; stale workers raise OutboxLeaseLostError."""
    session_factory = build_session_factory(pg_engine)
    ing_repo = PostgresIngestionRepository(session_factory)
    outbox_repo = PostgresOutboxRepository(session_factory)
    normalizer = DeterministicEventNormalizer()

    from sentinelvoice.ingestion.interfaces import RawConversationPayload

    raw = RawConversationPayload.model_validate(
        {
            "source_system": "lease-src",
            "conversation_id": "conv-lease-1",
            "agent_id": "agent-lease-1",
            "event_type": "conversation.turn",
            "occurred_at": "2026-12-04T05:00:00Z",
            "turns": [
                {
                    "turn_index": 0,
                    "speaker": "caller",
                    "text": "Testing lease recovery.",
                    "timestamp_utc": "2026-12-04T05:00:00Z",
                }
            ],
        }
    )
    now = datetime.now(UTC)
    event = normalizer.normalize(
        event_id=uuid4(),
        idempotency_key="lease-key-1",
        payload_digest=normalizer.compute_canonical_digest(raw),
        received_at_utc=now,
        raw=raw,
    )
    receipt = await ing_repo.persist_event_and_outbox(event=event, outbox_id=uuid4())

    first_claim = await outbox_repo.claim_pending_events(
        limit=10,
        now_utc=now + timedelta(seconds=1),
        lease_duration_seconds=10.0,
    )
    assert len(first_claim) == 1
    stale_token = first_claim[0].lease_token
    assert stale_token is not None

    # Unexpired lease must not be claimed by another worker
    unexpired = await outbox_repo.claim_pending_events(
        limit=10,
        now_utc=now + timedelta(seconds=5),
        lease_duration_seconds=10.0,
    )
    assert unexpired == ()

    # Expired lease can be reclaimed and gets a new ownership token
    reclaimed = await outbox_repo.claim_pending_events(
        limit=10,
        now_utc=now + timedelta(seconds=15),
        lease_duration_seconds=10.0,
    )
    assert len(reclaimed) == 1
    fresh_token = reclaimed[0].lease_token
    assert fresh_token is not None
    assert fresh_token != stale_token

    # Stale worker cannot complete or retry using old lease token
    with pytest.raises(OutboxLeaseLostError):
        await outbox_repo.mark_completed(
            outbox_id=reclaimed[0].id,
            lease_token=stale_token,
            processed_at=now + timedelta(seconds=16),
        )
    with pytest.raises(OutboxLeaseLostError):
        await outbox_repo.mark_retry_or_dead_letter(
            outbox_id=reclaimed[0].id,
            lease_token=stale_token,
            max_attempts=3,
            next_attempt_at=now + timedelta(seconds=20),
            error_code="STALE_ERR",
        )

    # Fresh owner completes cleanly and updates ingestion_events.updated_at
    await outbox_repo.mark_completed(
        outbox_id=reclaimed[0].id,
        lease_token=fresh_token,
        processed_at=now + timedelta(seconds=17),
    )
    stored = await outbox_repo.get_by_ingestion_event_id(receipt.event_id)
    assert stored is not None
    assert stored.status == OutboxStatus.COMPLETED

    # Completing an already-completed record fails with InvalidOutboxTransitionError
    with pytest.raises(InvalidOutboxTransitionError):
        await outbox_repo.mark_completed(
            outbox_id=reclaimed[0].id,
            lease_token=fresh_token,
            processed_at=now + timedelta(seconds=18),
        )


@pytest.mark.integration
@pytest.mark.postgres
async def test_outbox_dead_letter_and_ingestion_updated_at(pg_engine: AsyncEngine) -> None:
    """Exhausted retries move events to dead_letter and prevent automatic reclamation."""
    session_factory = build_session_factory(pg_engine)
    ing_repo = PostgresIngestionRepository(session_factory)
    outbox_repo = PostgresOutboxRepository(session_factory)
    normalizer = DeterministicEventNormalizer()

    from sentinelvoice.ingestion.interfaces import RawConversationPayload

    raw = RawConversationPayload.model_validate(
        {
            "source_system": "dlq-src",
            "conversation_id": "conv-dlq-1",
            "agent_id": "agent-dlq-1",
            "event_type": "conversation.escalated",
            "occurred_at": "2026-12-04T05:00:00Z",
            "turns": [
                {
                    "turn_index": 0,
                    "speaker": "agent",
                    "text": "Escalating call.",
                    "timestamp_utc": "2026-12-04T05:00:00Z",
                }
            ],
        }
    )
    now = datetime.now(UTC)
    event = normalizer.normalize(
        event_id=uuid4(),
        idempotency_key="dlq-key-1",
        payload_digest=normalizer.compute_canonical_digest(raw),
        received_at_utc=now,
        raw=raw,
    )
    receipt = await ing_repo.persist_event_and_outbox(event=event, outbox_id=uuid4())

    for expected_attempt in (1, 2):
        batch = await outbox_repo.claim_pending_events(
            limit=10,
            now_utc=now + timedelta(seconds=expected_attempt * 10),
            lease_duration_seconds=30.0,
        )
        assert len(batch) == 1
        assert batch[0].lease_token is not None

        with pytest.raises(InvalidOutboxTransitionError):
            await outbox_repo.mark_retry_or_dead_letter(
                outbox_id=batch[0].id,
                lease_token=batch[0].lease_token,
                max_attempts=0,
                next_attempt_at=now + timedelta(seconds=99),
                error_code="BAD_POLICY",
            )

        status_after = await outbox_repo.mark_retry_or_dead_letter(
            outbox_id=batch[0].id,
            lease_token=batch[0].lease_token,
            max_attempts=2,
            next_attempt_at=now + timedelta(seconds=(expected_attempt + 1) * 10),
            error_code=f"FAIL_STEP_{expected_attempt}",
        )
        if expected_attempt == 1:
            assert status_after == OutboxStatus.RETRYING
        else:
            assert status_after == OutboxStatus.DEAD_LETTER

    # Dead-letter event cannot be reclaimed
    after_dlq = await outbox_repo.claim_pending_events(
        limit=10,
        now_utc=now + timedelta(hours=1),
        lease_duration_seconds=30.0,
    )
    assert after_dlq == ()

    stored = await outbox_repo.get_by_ingestion_event_id(receipt.event_id)
    assert stored is not None
    assert stored.status == OutboxStatus.DEAD_LETTER
    assert stored.attempt_count == 2
    assert stored.last_error_code == "FAIL_STEP_2"
    assert stored.locked_until is None
    assert stored.lease_token is None

    async with session_factory() as session:
        ing_row = (
            await session.execute(
                select(IngestionEventORM).where(IngestionEventORM.id == receipt.event_id)
            )
        ).scalar_one()
        assert ing_row.status == "dead_letter"
        assert ing_row.updated_at >= ing_row.created_at


@pytest.mark.integration
@pytest.mark.postgres
async def test_postgres_check_constraints_enforce_integrity(pg_engine: AsyncEngine) -> None:
    """PostgreSQL CHECK constraints reject negative attempts, bad statuses/digests, and leases."""
    session_factory = build_session_factory(pg_engine)
    now = datetime.now(UTC)

    # 1. Invalid ingestion status
    with pytest.raises(IntegrityError):
        async with session_factory() as session:
            async with session.begin():
                session.add(
                    IngestionEventORM(
                        id=uuid4(),
                        source_system="chk-src",
                        idempotency_key="chk-bad-status",
                        conversation_id="conv-chk",
                        agent_id="agent-chk",
                        event_type=EventType.CONVERSATION_TURN.value,
                        occurred_at=now,
                        received_at=now,
                        payload={"ok": True},
                        payload_digest="a" * 64,
                        status="bogus_status",
                    )
                )

    # 2. Invalid payload_digest length (!= 64)
    with pytest.raises(IntegrityError):
        async with session_factory() as session:
            async with session.begin():
                session.add(
                    IngestionEventORM(
                        id=uuid4(),
                        source_system="chk-src",
                        idempotency_key="chk-bad-digest",
                        conversation_id="conv-chk",
                        agent_id="agent-chk",
                        event_type=EventType.CONVERSATION_TURN.value,
                        occurred_at=now,
                        received_at=now,
                        payload={"ok": True},
                        payload_digest="short_digest",
                        status="pending",
                    )
                )

    # Seed valid parent ingestion row for outbox constraint checks
    parent_id = uuid4()
    async with session_factory() as session:
        async with session.begin():
            session.add(
                IngestionEventORM(
                    id=parent_id,
                    source_system="chk-src",
                    idempotency_key="chk-valid-parent",
                    conversation_id="conv-chk",
                    agent_id="agent-chk",
                    event_type=EventType.CONVERSATION_TURN.value,
                    occurred_at=now,
                    received_at=now,
                    payload={"ok": True},
                    payload_digest="c" * 64,
                    status="pending",
                )
            )

    # 3. Negative attempt_count
    with pytest.raises(IntegrityError):
        async with session_factory() as session:
            async with session.begin():
                session.add(
                    OutboxEventORM(
                        id=uuid4(),
                        ingestion_event_id=parent_id,
                        event_type=EventType.CONVERSATION_TURN.value,
                        payload={"ok": True},
                        status="pending",
                        attempt_count=-1,
                        next_attempt_at=now,
                    )
                )

    # 4. Processing status without lease fields
    with pytest.raises(IntegrityError):
        async with session_factory() as session:
            async with session.begin():
                session.add(
                    OutboxEventORM(
                        id=uuid4(),
                        ingestion_event_id=parent_id,
                        event_type=EventType.CONVERSATION_TURN.value,
                        payload={"ok": True},
                        status="processing",
                        attempt_count=0,
                        next_attempt_at=now,
                        locked_until=None,
                        lease_token=None,
                    )
                )

    # 5. Pending status with non-null lease fields
    with pytest.raises(IntegrityError):
        async with session_factory() as session:
            async with session.begin():
                session.add(
                    OutboxEventORM(
                        id=uuid4(),
                        ingestion_event_id=parent_id,
                        event_type=EventType.CONVERSATION_TURN.value,
                        payload={"ok": True},
                        status="pending",
                        attempt_count=0,
                        next_attempt_at=now,
                        locked_until=now + timedelta(seconds=30),
                        lease_token=uuid4(),
                    )
                )

    # 6. Negative reclaim_count rejected by CHECK constraint
    with pytest.raises(IntegrityError):
        async with session_factory() as session:
            async with session.begin():
                session.add(
                    OutboxEventORM(
                        id=uuid4(),
                        ingestion_event_id=parent_id,
                        event_type=EventType.CONVERSATION_TURN.value,
                        payload={"ok": True},
                        status="pending",
                        attempt_count=0,
                        reclaim_count=-1,
                        next_attempt_at=now,
                    )
                )


@pytest.mark.integration
@pytest.mark.postgres
async def test_postgres_bounded_crash_recovery_reclaim_limit(pg_engine: AsyncEngine) -> None:
    """Repeated worker crashes beyond max_lease_reclaims quarantine event to dead_letter."""
    session_factory = build_session_factory(pg_engine)
    ing_repo = PostgresIngestionRepository(session_factory)
    outbox_repo = PostgresOutboxRepository(session_factory)
    normalizer = DeterministicEventNormalizer()

    from sentinelvoice.ingestion.interfaces import RawConversationPayload

    raw = RawConversationPayload.model_validate(
        {
            "source_system": "crash-src",
            "conversation_id": "conv-crash-limit",
            "agent_id": "agent-crash",
            "event_type": "conversation.turn",
            "occurred_at": "2026-12-04T05:00:00Z",
            "turns": [
                {
                    "turn_index": 0,
                    "speaker": "caller",
                    "text": "Simulated crash loop.",
                    "timestamp_utc": "2026-12-04T05:00:00Z",
                }
            ],
        }
    )
    now = datetime.now(UTC)
    event = normalizer.normalize(
        event_id=uuid4(),
        idempotency_key="crash-loop-key",
        payload_digest=normalizer.compute_canonical_digest(raw),
        received_at_utc=now,
        raw=raw,
    )
    receipt = await ing_repo.persist_event_and_outbox(event=event, outbox_id=uuid4())

    # Initial claim (reclaim_count=0)
    b0 = await outbox_repo.claim_batch(
        limit=5,
        now_utc=now + timedelta(seconds=1),
        lease_duration_seconds=5.0,
        max_lease_reclaims=2,
    )
    assert len(b0.records) == 1
    assert b0.reclaimed_count == 0
    assert b0.records[0].reclaim_count == 0

    # Crash #1 -> reclaim #1 (allowed)
    b1 = await outbox_repo.claim_batch(
        limit=5,
        now_utc=now + timedelta(seconds=10),
        lease_duration_seconds=5.0,
        max_lease_reclaims=2,
    )
    assert len(b1.records) == 1
    assert b1.reclaimed_count == 1
    assert b1.records[0].reclaim_count == 1

    # Crash #2 -> reclaim #2 (allowed)
    b2 = await outbox_repo.claim_batch(
        limit=5,
        now_utc=now + timedelta(seconds=20),
        lease_duration_seconds=5.0,
        max_lease_reclaims=2,
    )
    assert len(b2.records) == 1
    assert b2.reclaimed_count == 1
    assert b2.records[0].reclaim_count == 2

    # Crash #3 -> reclaim #3 > max_lease_reclaims(2) -> dead_letter!
    b3 = await outbox_repo.claim_batch(
        limit=5,
        now_utc=now + timedelta(seconds=30),
        lease_duration_seconds=5.0,
        max_lease_reclaims=2,
    )
    assert b3.records == ()
    assert b3.reclaimed_count == 1
    assert b3.dead_lettered_count == 1

    stored = await outbox_repo.get_by_ingestion_event_id(receipt.event_id)
    assert stored is not None
    assert stored.status == OutboxStatus.DEAD_LETTER
    assert stored.reclaim_count == 3
    assert stored.last_error_code == "LEASE_RECLAIM_LIMIT_EXCEEDED"
    assert stored.locked_until is None
    assert stored.lease_token is None

    async with session_factory() as session:
        ing = (
            await session.execute(
                select(IngestionEventORM).where(IngestionEventORM.id == receipt.event_id)
            )
        ).scalar_one()
        assert ing.status == "dead_letter"


@pytest.mark.integration
@pytest.mark.postgres
async def test_postgres_lease_renewal_and_stale_renewal_rejected(pg_engine: AsyncEngine) -> None:
    """Lease renewal extends unexpired lease for current owner and rejects stale owners."""
    session_factory = build_session_factory(pg_engine)
    ing_repo = PostgresIngestionRepository(session_factory)
    outbox_repo = PostgresOutboxRepository(session_factory)
    normalizer = DeterministicEventNormalizer()

    from sentinelvoice.ingestion.interfaces import RawConversationPayload

    raw = RawConversationPayload.model_validate(
        {
            "source_system": "renew-src",
            "conversation_id": "conv-renew-1",
            "agent_id": "agent-renew",
            "event_type": "conversation.turn",
            "occurred_at": "2026-12-04T05:00:00Z",
            "turns": [
                {
                    "turn_index": 0,
                    "speaker": "caller",
                    "text": "Renew lease check.",
                    "timestamp_utc": "2026-12-04T05:00:00Z",
                }
            ],
        }
    )
    now = datetime.now(UTC)
    event = normalizer.normalize(
        event_id=uuid4(),
        idempotency_key="renew-key-1",
        payload_digest=normalizer.compute_canonical_digest(raw),
        received_at_utc=now,
        raw=raw,
    )
    await ing_repo.persist_event_and_outbox(event=event, outbox_id=uuid4())

    first = await outbox_repo.claim_pending_events(
        limit=1, now_utc=now + timedelta(seconds=1), lease_duration_seconds=10.0
    )
    assert len(first) == 1
    token_1 = first[0].lease_token
    assert token_1 is not None

    extended = await outbox_repo.renew_lease(
        outbox_id=first[0].id,
        lease_token=token_1,
        now_utc=now + timedelta(seconds=5),
        lease_duration_seconds=10.0,
    )
    assert extended == now + timedelta(seconds=15)

    # At t+12s the extended lease is still valid and cannot be reclaimed
    assert (
        await outbox_repo.claim_pending_events(
            limit=1, now_utc=now + timedelta(seconds=12), lease_duration_seconds=10.0
        )
        == ()
    )

    # After t+15s it expires and another worker reclaims with token_2
    reclaimed = await outbox_repo.claim_pending_events(
        limit=1, now_utc=now + timedelta(seconds=16), lease_duration_seconds=10.0
    )
    assert len(reclaimed) == 1
    token_2 = reclaimed[0].lease_token
    assert token_2 is not None and token_2 != token_1

    # Stale worker cannot renew with token_1
    with pytest.raises(OutboxLeaseLostError):
        await outbox_repo.renew_lease(
            outbox_id=first[0].id,
            lease_token=token_1,
            now_utc=now + timedelta(seconds=17),
            lease_duration_seconds=10.0,
        )

    await outbox_repo.mark_completed(
        outbox_id=first[0].id,
        lease_token=token_2,
        processed_at=now + timedelta(seconds=18),
    )

    with pytest.raises(InvalidOutboxTransitionError):
        await outbox_repo.renew_lease(
            outbox_id=first[0].id,
            lease_token=token_2,
            now_utc=now + timedelta(seconds=19),
            lease_duration_seconds=10.0,
        )


@pytest.mark.integration
@pytest.mark.postgres
async def test_postgres_worker_end_to_end_and_duplicate_delivery_idempotency(
    pg_engine: AsyncEngine,
) -> None:
    """OutboxWorker processes PostgreSQL events and duplicate deliveries yield one receipt."""
    session_factory = build_session_factory(pg_engine)
    ing_repo = PostgresIngestionRepository(session_factory)
    outbox_repo = PostgresOutboxRepository(session_factory)
    receipt_repo = PostgresProcessingReceiptRepository(session_factory)
    normalizer = DeterministicEventNormalizer()

    from sentinelvoice.ingestion.interfaces import RawConversationPayload

    current_time = datetime(2026, 12, 4, 12, 0, 0, tzinfo=UTC)

    async def _seed(key: str) -> UUID:
        raw = RawConversationPayload.model_validate(
            {
                "source_system": "worker-e2e",
                "conversation_id": f"conv-{key}",
                "agent_id": "agent-e2e",
                "event_type": "conversation.completed",
                "occurred_at": "2026-12-04T11:59:00Z",
                "turns": [
                    {
                        "turn_index": 0,
                        "speaker": "caller",
                        "text": f"Payload {key}",
                        "timestamp_utc": "2026-12-04T11:59:00Z",
                    }
                ],
            }
        )
        ev = normalizer.normalize(
            event_id=uuid4(),
            idempotency_key=key,
            payload_digest=normalizer.compute_canonical_digest(raw),
            received_at_utc=current_time,
            raw=raw,
        )
        rec = await ing_repo.persist_event_and_outbox(event=ev, outbox_id=uuid4())
        return rec.event_id

    ev_ok = await _seed("ok")
    ev_retry = await _seed("retry")
    ev_perm = await _seed("perm")
    ev_dup = await _seed("dup")

    retry_attempts = 0
    dup_handler_calls = 0

    class _IdempotentTestHandler:
        async def handle(self, event: OutboxRecord) -> None:
            nonlocal retry_attempts, dup_handler_calls
            if event.ingestion_event_id == ev_perm:
                raise PermanentHandlerError("invalid policy payload", error_code="PERM_BAD")
            if event.ingestion_event_id == ev_retry and retry_attempts == 0:
                retry_attempts += 1
                raise RetryableHandlerError("temporary failure", error_code="RETRY_TEMP")
            if event.ingestion_event_id == ev_dup:
                dup_handler_calls += 1
                # Simulate crash AFTER durable side effect on first delivery
                created = await receipt_repo.record_receipt_idempotent(
                    ingestion_event_id=event.ingestion_event_id,
                    outbox_event_id=event.id,
                    handler_name="idempotent_test_handler",
                    processed_at=current_time,
                )
                if dup_handler_calls == 1:
                    assert created is True
                    raise RetryableHandlerError("crashed after side effect", error_code="POST_FX")
                assert created is False
                return

            await receipt_repo.record_receipt_idempotent(
                ingestion_event_id=event.ingestion_event_id,
                outbox_event_id=event.id,
                handler_name="idempotent_test_handler",
                processed_at=current_time,
            )

    metrics = InMemoryMetricsRecorder()
    cfg = OutboxWorkerConfig(
        batch_size=10,
        poll_interval_seconds=0.05,
        max_concurrency=4,
        lease_duration_seconds=10.0,
        heartbeat_interval_seconds=2.0,
        max_lease_reclaims=3,
        max_retry_attempts=3,
        retry_backoff_base_seconds=1.0,
        handler_timeout_seconds=5.0,
    )
    worker = OutboxWorker(
        outbox_repository=outbox_repo,
        handler=_IdempotentTestHandler(),
        config=cfg,
        metrics=metrics,
        clock=lambda: current_time,
    )

    # First pass: ok completes, perm dead-letters, retry & dup go to retrying
    assert await worker.run_once_and_drain() == 4

    # Advance clock past backoff for retry & dup
    current_time = current_time + timedelta(seconds=5)
    assert await worker.run_once_and_drain() == 2

    assert (await outbox_repo.get_by_ingestion_event_id(ev_ok)).status == OutboxStatus.COMPLETED  # type: ignore[union-attr]
    assert (await outbox_repo.get_by_ingestion_event_id(ev_retry)).status == OutboxStatus.COMPLETED  # type: ignore[union-attr]
    assert (await outbox_repo.get_by_ingestion_event_id(ev_perm)).status == OutboxStatus.DEAD_LETTER  # type: ignore[union-attr]
    assert (await outbox_repo.get_by_ingestion_event_id(ev_dup)).status == OutboxStatus.COMPLETED  # type: ignore[union-attr]
    assert dup_handler_calls == 2

    async with session_factory() as session:
        receipt_count = (
            await session.execute(select(func.count()).select_from(OutboxProcessingReceiptORM))
        ).scalar_one()
        # 3 completed events -> 3 unique receipts (ev_dup delivered twice still produced 1 receipt!)
        assert receipt_count == 3
