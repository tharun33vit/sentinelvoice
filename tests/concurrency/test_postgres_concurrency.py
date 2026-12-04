"""Real PostgreSQL concurrency tests (50+ concurrent submissions)."""

import asyncio
import os
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest
import pytest_asyncio
from alembic import command
from alembic.config import Config
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncEngine

from sentinelvoice.config.settings import Settings
from sentinelvoice.domain.errors import OutboxLeaseLostError
from sentinelvoice.domain.models import OutboxStatus
from sentinelvoice.main import create_app
from sentinelvoice.normalization.normalizer import DeterministicEventNormalizer
from sentinelvoice.persistence.engine import build_async_engine, build_session_factory
from sentinelvoice.persistence.models import IngestionEventORM, OutboxEventORM
from sentinelvoice.persistence.repositories import (
    PostgresIngestionRepository,
    PostgresOutboxRepository,
)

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
    )
    app = create_app(settings=settings)
    session_factory = build_session_factory(pg_concurrency_engine)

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
    )
    app = create_app(settings=settings)
    session_factory = build_session_factory(pg_concurrency_engine)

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
