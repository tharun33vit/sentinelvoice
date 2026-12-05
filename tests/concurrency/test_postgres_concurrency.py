"""Real PostgreSQL concurrency tests (50+ concurrent submissions)."""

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
from sqlalchemy.ext.asyncio import AsyncEngine

from sentinelvoice.config.settings import Settings
from sentinelvoice.domain.errors import OutboxLeaseLostError
from sentinelvoice.domain.models import OutboxRecord, OutboxStatus
from sentinelvoice.main import create_app
from sentinelvoice.normalization.normalizer import DeterministicEventNormalizer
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
            "PostgreSQL concurrency tests skipped: SENTINELVOICE_TEST_DATABASE_URL is not set."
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
async def pg_concurrency_engine() -> AsyncIterator[AsyncEngine]:
    """Prepare fresh PostgreSQL schema for concurrency testing."""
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


@pytest.mark.concurrency
@pytest.mark.postgres
async def test_50_concurrent_identical_submissions_create_one_event(
    pg_concurrency_engine: AsyncEngine,
) -> None:
    """50 concurrent identical requests produce 1 ingestion + 1 outbox row and same event_id."""
    db_url = _get_test_db_url()
    settings = Settings(
        _env_file=None,
        env="test",
        database_url=db_url,
        db_pool_size=25,
        db_max_overflow=30,
        api_auth_enabled=False,
    )
    session_factory = build_session_factory(pg_concurrency_engine)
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
        "source_system": "concurrency-src",
        "conversation_id": "conv-conc-50",
        "agent_id": "agent-conc-1",
        "event_type": "conversation.completed",
        "occurred_at": "2026-12-04T05:00:00Z",
        "turns": [
            {
                "turn_index": 0,
                "speaker": "caller",
                "text": "Confirming $500 payment.",
                "timestamp_utc": "2026-12-04T05:00:00Z",
            }
        ],
    }

    transport = ASGITransport(app=app)
    try:
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:

            async def _submit() -> tuple[int, str]:
                resp = await client.post(
                    "/v1/events",
                    headers={"X-Idempotency-Key": "conc-key-identical"},
                    json=payload,
                )
                return resp.status_code, resp.json()["event_id"]

            results = await asyncio.gather(*[_submit() for _ in range(50)])
    finally:
        if app.state.db_engine is not None:
            await app.state.db_engine.dispose()

    statuses = [status for status, _ in results]
    event_ids = {event_id for _, event_id in results}

    assert len(event_ids) == 1
    assert statuses.count(202) == 1
    assert statuses.count(200) == 49

    async with session_factory() as session:
        ing_count = (
            await session.execute(select(func.count()).select_from(IngestionEventORM))
        ).scalar_one()
        out_count = (
            await session.execute(select(func.count()).select_from(OutboxEventORM))
        ).scalar_one()
        assert ing_count == 1
        assert out_count == 1


@pytest.mark.concurrency
@pytest.mark.postgres
async def test_50_concurrent_conflicting_submissions_preserve_winner(
    pg_concurrency_engine: AsyncEngine,
) -> None:
    """50 concurrent mixed requests commit 1 winner and return 409 for conflicts."""
    db_url = _get_test_db_url()
    settings = Settings(
        _env_file=None,
        env="test",
        database_url=db_url,
        db_pool_size=25,
        db_max_overflow=30,
        api_auth_enabled=False,
    )
    session_factory = build_session_factory(pg_concurrency_engine)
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

    payload_a = {
        "source_system": "concurrency-src",
        "conversation_id": "conv-race-a",
        "agent_id": "agent-a",
        "event_type": "conversation.turn",
        "occurred_at": "2026-12-04T05:00:00Z",
        "turns": [
            {
                "turn_index": 0,
                "speaker": "caller",
                "text": "Payload A",
                "timestamp_utc": "2026-12-04T05:00:00Z",
            }
        ],
    }
    payload_b = {
        "source_system": "concurrency-src",
        "conversation_id": "conv-race-b",
        "agent_id": "agent-b",
        "event_type": "conversation.turn",
        "occurred_at": "2026-12-04T05:00:00Z",
        "turns": [
            {
                "turn_index": 0,
                "speaker": "caller",
                "text": "Payload B",
                "timestamp_utc": "2026-12-04T05:00:00Z",
            }
        ],
    }

    transport = ASGITransport(app=app)
    try:
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:

            async def _submit(idx: int) -> tuple[int, str]:
                body = payload_a if idx % 2 == 0 else payload_b
                label = "A" if idx % 2 == 0 else "B"
                resp = await client.post(
                    "/v1/events",
                    headers={"X-Idempotency-Key": "conc-key-conflict"},
                    json=body,
                )
                return resp.status_code, label

            results = await asyncio.gather(*[_submit(i) for i in range(50)])
    finally:
        if app.state.db_engine is not None:
            await app.state.db_engine.dispose()

    winners = [label for code, label in results if code == 202]
    assert len(winners) == 1
    winner_label = winners[0]
    expected_conv = "conv-race-a" if winner_label == "A" else "conv-race-b"

    for code, label in results:
        if label == winner_label:
            assert code in (200, 202)
        else:
            assert code == 409

    async with session_factory() as session:
        rows = (await session.execute(select(IngestionEventORM))).scalars().all()
        assert len(rows) == 1
        assert rows[0].conversation_id == expected_conv

        out_count = (
            await session.execute(select(func.count()).select_from(OutboxEventORM))
        ).scalar_one()
        assert out_count == 1


@pytest.mark.concurrency
@pytest.mark.postgres
async def test_concurrent_workers_cannot_double_claim_same_event(
    pg_concurrency_engine: AsyncEngine,
) -> None:
    """Two concurrent workers racing to claim a single event yield at most one winner."""
    session_factory = build_session_factory(pg_concurrency_engine)
    ing_repo = PostgresIngestionRepository(session_factory)
    outbox_repo = PostgresOutboxRepository(session_factory)
    normalizer = DeterministicEventNormalizer()

    from sentinelvoice.ingestion.interfaces import RawConversationPayload

    raw = RawConversationPayload.model_validate(
        {
            "source_system": "worker-race-src",
            "conversation_id": "conv-worker-race-1",
            "agent_id": "agent-w1",
            "event_type": "conversation.completed",
            "occurred_at": "2026-12-04T05:00:00Z",
            "turns": [
                {
                    "turn_index": 0,
                    "speaker": "caller",
                    "text": "Single outbox race test.",
                    "timestamp_utc": "2026-12-04T05:00:00Z",
                }
            ],
        }
    )
    now = datetime.now(UTC)
    event = normalizer.normalize(
        event_id=uuid4(),
        idempotency_key="worker-race-single",
        payload_digest=normalizer.compute_canonical_digest(raw),
        received_at_utc=now,
        raw=raw,
    )
    await ing_repo.persist_event_and_outbox(event=event, outbox_id=uuid4())

    claims = await asyncio.gather(
        outbox_repo.claim_pending_events(
            limit=5, now_utc=now + timedelta(seconds=1), lease_duration_seconds=30.0
        ),
        outbox_repo.claim_pending_events(
            limit=5, now_utc=now + timedelta(seconds=1), lease_duration_seconds=30.0
        ),
    )
    claimed_ids = [rec.id for batch in claims for rec in batch]
    assert len(claimed_ids) == 1


@pytest.mark.concurrency
@pytest.mark.postgres
async def test_concurrent_workers_distribute_events_without_overlap(
    pg_concurrency_engine: AsyncEngine,
) -> None:
    """Four concurrent workers claiming batches distribute 20 events with zero overlap."""
    session_factory = build_session_factory(pg_concurrency_engine)
    ing_repo = PostgresIngestionRepository(session_factory)
    outbox_repo = PostgresOutboxRepository(session_factory)
    normalizer = DeterministicEventNormalizer()

    from sentinelvoice.ingestion.interfaces import RawConversationPayload

    now = datetime.now(UTC)
    expected_ids = set()
    for idx in range(20):
        raw = RawConversationPayload.model_validate(
            {
                "source_system": "worker-dist-src",
                "conversation_id": f"conv-dist-{idx}",
                "agent_id": "agent-dist",
                "event_type": "conversation.turn",
                "occurred_at": "2026-12-04T05:00:00Z",
                "turns": [
                    {
                        "turn_index": 0,
                        "speaker": "caller",
                        "text": f"Turn payload {idx}",
                        "timestamp_utc": "2026-12-04T05:00:00Z",
                    }
                ],
            }
        )
        event = normalizer.normalize(
            event_id=uuid4(),
            idempotency_key=f"dist-key-{idx}",
            payload_digest=normalizer.compute_canonical_digest(raw),
            received_at_utc=now,
            raw=raw,
        )
        receipt = await ing_repo.persist_event_and_outbox(event=event, outbox_id=uuid4())
        expected_ids.add(receipt.outbox_event_id)

    batches = await asyncio.gather(
        *[
            outbox_repo.claim_pending_events(
                limit=5,
                now_utc=now + timedelta(seconds=1),
                lease_duration_seconds=30.0,
            )
            for _ in range(4)
        ]
    )
    all_claimed = [rec.id for batch in batches for rec in batch]
    assert len(all_claimed) == 20
    assert set(all_claimed) == expected_ids


@pytest.mark.concurrency
@pytest.mark.postgres
async def test_concurrent_stale_vs_fresh_lease_completion_prevents_corruption(
    pg_concurrency_engine: AsyncEngine,
) -> None:
    """Concurrent completion between stale and reclaimed owners rejects stale worker cleanly."""
    session_factory = build_session_factory(pg_concurrency_engine)
    ing_repo = PostgresIngestionRepository(session_factory)
    outbox_repo = PostgresOutboxRepository(session_factory)
    normalizer = DeterministicEventNormalizer()

    from sentinelvoice.ingestion.interfaces import RawConversationPayload

    raw = RawConversationPayload.model_validate(
        {
            "source_system": "stale-race-src",
            "conversation_id": "conv-stale-race",
            "agent_id": "agent-sr",
            "event_type": "conversation.completed",
            "occurred_at": "2026-12-04T05:00:00Z",
            "turns": [
                {
                    "turn_index": 0,
                    "speaker": "agent",
                    "text": "Testing stale race.",
                    "timestamp_utc": "2026-12-04T05:00:00Z",
                }
            ],
        }
    )
    now = datetime.now(UTC)
    event = normalizer.normalize(
        event_id=uuid4(),
        idempotency_key="stale-race-key",
        payload_digest=normalizer.compute_canonical_digest(raw),
        received_at_utc=now,
        raw=raw,
    )
    receipt = await ing_repo.persist_event_and_outbox(event=event, outbox_id=uuid4())

    first = await outbox_repo.claim_pending_events(
        limit=1, now_utc=now + timedelta(seconds=1), lease_duration_seconds=5.0
    )
    stale_token = first[0].lease_token
    assert stale_token is not None

    reclaimed = await outbox_repo.claim_pending_events(
        limit=1, now_utc=now + timedelta(seconds=10), lease_duration_seconds=10.0
    )
    fresh_token = reclaimed[0].lease_token
    assert fresh_token is not None
    assert fresh_token != stale_token

    stale_ts = now + timedelta(seconds=11)
    fresh_ts = now + timedelta(seconds=12)
    results = await asyncio.gather(
        outbox_repo.mark_completed(
            outbox_id=reclaimed[0].id,
            lease_token=stale_token,
            processed_at=stale_ts,
        ),
        outbox_repo.mark_completed(
            outbox_id=reclaimed[0].id,
            lease_token=fresh_token,
            processed_at=fresh_ts,
        ),
        return_exceptions=True,
    )
    assert isinstance(results[0], OutboxLeaseLostError)
    assert results[1] is None

    stored = await outbox_repo.get_by_ingestion_event_id(receipt.event_id)
    assert stored is not None
    assert stored.status == OutboxStatus.COMPLETED
    assert stored.processed_at == fresh_ts


@pytest.mark.concurrency
@pytest.mark.postgres
async def test_two_outbox_workers_process_concurrently_without_double_receipts(
    pg_concurrency_engine: AsyncEngine,
) -> None:
    """Two concurrent OutboxWorker instances process 12 events once each with 12 receipts."""
    session_factory = build_session_factory(pg_concurrency_engine)
    ing_repo = PostgresIngestionRepository(session_factory)
    outbox_repo = PostgresOutboxRepository(session_factory)
    receipt_repo = PostgresProcessingReceiptRepository(session_factory)
    normalizer = DeterministicEventNormalizer()

    from sentinelvoice.ingestion.interfaces import RawConversationPayload

    now = datetime.now(UTC)
    for idx in range(12):
        raw = RawConversationPayload.model_validate(
            {
                "source_system": "two-workers-src",
                "conversation_id": f"conv-2w-{idx}",
                "agent_id": "agent-2w",
                "event_type": "conversation.completed",
                "occurred_at": "2026-12-04T05:00:00Z",
                "turns": [
                    {
                        "turn_index": 0,
                        "speaker": "caller",
                        "text": f"Concurrent worker message {idx}",
                        "timestamp_utc": "2026-12-04T05:00:00Z",
                    }
                ],
            }
        )
        ev = normalizer.normalize(
            event_id=uuid4(),
            idempotency_key=f"2w-key-{idx}",
            payload_digest=normalizer.compute_canonical_digest(raw),
            received_at_utc=now,
            raw=raw,
        )
        await ing_repo.persist_event_and_outbox(event=ev, outbox_id=uuid4())

    handler_calls: list[UUID] = []

    class _ConcurrentReceiptHandler:
        async def handle(self, event: OutboxRecord) -> None:
            handler_calls.append(event.ingestion_event_id)
            await asyncio.sleep(0.01)
            await receipt_repo.record_receipt_idempotent(
                ingestion_event_id=event.ingestion_event_id,
                outbox_event_id=event.id,
                handler_name="two_worker_handler",
                processed_at=datetime.now(UTC),
            )

    cfg = OutboxWorkerConfig(
        batch_size=3,
        poll_interval_seconds=0.01,
        max_concurrency=3,
        lease_duration_seconds=10.0,
        heartbeat_interval_seconds=2.0,
        max_lease_reclaims=3,
        max_retry_attempts=3,
        retry_backoff_base_seconds=0.5,
        handler_timeout_seconds=5.0,
    )
    worker_a = OutboxWorker(
        outbox_repository=outbox_repo,
        handler=_ConcurrentReceiptHandler(),
        config=cfg,
    )
    worker_b = OutboxWorker(
        outbox_repository=outbox_repo,
        handler=_ConcurrentReceiptHandler(),
        config=cfg,
    )

    await worker_a.start()
    await worker_b.start()
    try:
        deadline = asyncio.get_running_loop().time() + 5.0
        while asyncio.get_running_loop().time() < deadline:
            async with session_factory() as session:
                completed_count = (
                    await session.execute(
                        select(func.count())
                        .select_from(OutboxEventORM)
                        .where(OutboxEventORM.status == "completed")
                    )
                ).scalar_one()
            if completed_count == 12:
                break
            await asyncio.sleep(0.02)
    finally:
        await asyncio.gather(
            worker_a.stop(timeout_seconds=2.0),
            worker_b.stop(timeout_seconds=2.0),
        )

    assert len(handler_calls) == 12
    assert len(set(handler_calls)) == 12

    async with session_factory() as session:
        receipt_count = (
            await session.execute(select(func.count()).select_from(OutboxProcessingReceiptORM))
        ).scalar_one()
        assert receipt_count == 12


@pytest.mark.concurrency
@pytest.mark.postgres
async def test_concurrent_lease_renewal_vs_reclaim_preserves_single_owner(
    pg_concurrency_engine: AsyncEngine,
) -> None:
    """Racing renew_lease vs expired claim_batch maintains single-owner lease exclusivity."""
    session_factory = build_session_factory(pg_concurrency_engine)
    ing_repo = PostgresIngestionRepository(session_factory)
    outbox_repo = PostgresOutboxRepository(session_factory)
    normalizer = DeterministicEventNormalizer()

    from sentinelvoice.ingestion.interfaces import RawConversationPayload

    raw = RawConversationPayload.model_validate(
        {
            "source_system": "renew-race-src",
            "conversation_id": "conv-renew-race",
            "agent_id": "agent-rr",
            "event_type": "conversation.turn",
            "occurred_at": "2026-12-04T05:00:00Z",
            "turns": [
                {
                    "turn_index": 0,
                    "speaker": "caller",
                    "text": "Testing renew vs reclaim race.",
                    "timestamp_utc": "2026-12-04T05:00:00Z",
                }
            ],
        }
    )
    now = datetime.now(UTC)
    ev = normalizer.normalize(
        event_id=uuid4(),
        idempotency_key="renew-race-key",
        payload_digest=normalizer.compute_canonical_digest(raw),
        received_at_utc=now,
        raw=raw,
    )
    receipt = await ing_repo.persist_event_and_outbox(event=ev, outbox_id=uuid4())

    first = await outbox_repo.claim_pending_events(
        limit=1, now_utc=now + timedelta(seconds=1), lease_duration_seconds=5.0
    )
    token_1 = first[0].lease_token
    assert token_1 is not None

    race_time = now + timedelta(seconds=10)
    renew_res, reclaim_res = await asyncio.gather(
        outbox_repo.renew_lease(
            outbox_id=first[0].id,
            lease_token=token_1,
            now_utc=race_time,
            lease_duration_seconds=10.0,
        ),
        outbox_repo.claim_batch(
            limit=1,
            now_utc=race_time,
            lease_duration_seconds=10.0,
            max_lease_reclaims=3,
        ),
        return_exceptions=True,
    )

    stored = await outbox_repo.get_by_ingestion_event_id(receipt.event_id)
    assert stored is not None
    assert stored.status == OutboxStatus.PROCESSING
    assert stored.lease_token is not None

    if isinstance(renew_res, OutboxLeaseLostError):
        # Reclaim won first: stale renew failed, new token is active
        assert not isinstance(reclaim_res, BaseException)
        assert len(reclaim_res.records) == 1
        assert stored.lease_token == reclaim_res.records[0].lease_token
        assert stored.lease_token != token_1
    else:
        # Renew won first: extended lease blocked reclaim
        assert not isinstance(renew_res, BaseException)
        assert not isinstance(reclaim_res, BaseException)
        assert reclaim_res.records == ()
        assert stored.lease_token == token_1
