"""Real PostgreSQL integration tests for full production FastAPI runtime wiring (Stage R3)."""

from __future__ import annotations

import asyncio
import os
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
import pytest_asyncio
from alembic import command
from alembic.config import Config
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncEngine

from sentinelvoice.audit.models import AuditEventCategory
from sentinelvoice.config.settings import Settings
from sentinelvoice.domain.models import OutboxStatus
from sentinelvoice.main import create_app
from sentinelvoice.persistence.engine import build_async_engine, build_session_factory
from sentinelvoice.persistence.models import (
    AuditRecordORM,
    ConversationORM,
    IngestionEventORM,
    OutboxEventORM,
    OutboxProcessingReceiptORM,
)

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
async def pg_migrated_url() -> AsyncIterator[str]:
    """Ensure clean migrated PostgreSQL database schema for each runtime test."""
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
    yield db_url


@pytest.mark.integration
@pytest.mark.postgres
async def test_production_runtime_post_events_persists_ingestion_outbox_and_audit_atomically(
    pg_migrated_url: str,
) -> None:
    """Real create_app(settings) + lifespan persists ingestion, outbox, and audit atomically."""
    from pydantic import SecretStr

    runtime_settings = Settings(
        _env_file=None,
        env="test",
        log_level="WARNING",
        database_url=pg_migrated_url,
        outbox_worker_enabled=False,
        api_bearer_token=SecretStr("pg-runtime-bearer-token-123456"),
    )
    app = create_app(settings=runtime_settings)

    now_iso = datetime.now(UTC).isoformat()
    conversation_id = f"conv-rt-{uuid4().hex[:8]}"
    payload: dict[str, Any] = {
        "source_system": "r3-runtime-test",
        "conversation_id": conversation_id,
        "agent_id": "agent-runtime-1",
        "event_type": "conversation.started",
        "occurred_at": now_iso,
        "turns": [
            {
                "turn_index": 0,
                "speaker": "caller",
                "text": "Hello, I need help with my account.",
                "timestamp_utc": now_iso,
            }
        ],
        "metadata": {"source": "r3-runtime-test"},
    }

    async with app.router.lifespan_context(app):
        assert app.state.audit_service is not None
        assert app.state.unit_of_work is not None
        assert app.state.outbox_worker is not None
        assert app.state.outbox_worker.is_running is False

        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            ready_resp = await client.get("/readyz")
            assert ready_resp.status_code == 200
            assert ready_resp.json()["ready"] is True

            ingest_resp = await client.post(
                "/v1/events",
                json=payload,
                headers={
                    "Authorization": "Bearer pg-runtime-bearer-token-123456",
                    "X-Idempotency-Key": f"rt-idem-{uuid4().hex}",
                },
            )
            assert ingest_resp.status_code == 202
            body = ingest_resp.json()
            assert body["conversation_id"] == conversation_id

            # Process queued outbox item through runtime worker synchronously once
            processed = await app.state.outbox_worker.run_once_and_drain()
            assert processed == 1

            report = await app.state.audit_service.verify_chain()
            assert report.valid is True
            assert report.checked_records >= 2

    # Verify persisted rows directly using an independent PostgreSQL inspection engine
    inspect_engine: AsyncEngine = build_async_engine(runtime_settings)
    try:
        sf = build_session_factory(inspect_engine)
        async with sf() as session:
            ing_rows = (
                (
                    await session.execute(
                        select(IngestionEventORM).where(
                            IngestionEventORM.conversation_id == conversation_id
                        )
                    )
                )
                .scalars()
                .all()
            )
            assert len(ing_rows) == 1
            ingestion_row = ing_rows[0]
            assert str(ingestion_row.id) == body["event_id"]

            outbox_rows = (
                (
                    await session.execute(
                        select(OutboxEventORM).where(
                            OutboxEventORM.ingestion_event_id == ingestion_row.id
                        )
                    )
                )
                .scalars()
                .all()
            )
            conv_rows = (
                (
                    await session.execute(
                        select(ConversationORM).where(
                            ConversationORM.conversation_id == conversation_id
                        )
                    )
                )
                .scalars()
                .all()
            )
            receipt_rows = (
                (
                    await session.execute(
                        select(OutboxProcessingReceiptORM).where(
                            OutboxProcessingReceiptORM.ingestion_event_id == ingestion_row.id,
                            OutboxProcessingReceiptORM.outbox_event_id == outbox_rows[0].id,
                        )
                    )
                )
                .scalars()
                .all()
            )
            audit_rows = (
                (
                    await session.execute(
                        select(AuditRecordORM)
                        .where(AuditRecordORM.conversation_id == conversation_id)
                        .order_by(AuditRecordORM.chain_sequence.asc())
                    )
                )
                .scalars()
                .all()
            )

        assert len(outbox_rows) == 1
        assert str(outbox_rows[0].id) == body["outbox_event_id"]
        assert len(receipt_rows) == 1
        assert len(conv_rows) == 1
        recorded_types = {row.event_type for row in audit_rows}
        assert AuditEventCategory.INGESTION_ACCEPTED.value in recorded_types
        assert AuditEventCategory.CONVERSATION_STATE_CHANGED.value in recorded_types
    finally:
        await inspect_engine.dispose()


async def _wait_for_outbox_terminal_status(
    *,
    session_factory: Any,
    ingestion_event_id: Any,
    timeout_seconds: float = 10.0,
    poll_interval_seconds: float = 0.05,
) -> OutboxEventORM:
    """Poll PostgreSQL within a bounded timeout until the outbox row reaches a terminal state."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout_seconds
    terminal_statuses = {OutboxStatus.COMPLETED.value, OutboxStatus.DEAD_LETTER.value}

    while True:
        async with session_factory() as session:
            row = (
                await session.execute(
                    select(OutboxEventORM).where(
                        OutboxEventORM.ingestion_event_id == ingestion_event_id
                    )
                )
            ).scalar_one_or_none()
            if row is not None and row.status in terminal_statuses:
                return row

        if loop.time() >= deadline:
            last_status = row.status if row is not None else "missing"
            raise TimeoutError(
                f"Timed out after {timeout_seconds}s waiting for outbox terminal status "
                f"(last status={last_status})."
            )
        await asyncio.sleep(poll_interval_seconds)


@pytest.mark.integration
@pytest.mark.postgres
async def test_production_runtime_background_worker_lifecycle_end_to_end(
    pg_migrated_url: str,
) -> None:
    """Real FastAPI lifespan starts OutboxWorker, processes POST /v1/events, and shuts down."""
    from pydantic import SecretStr

    runtime_settings = Settings(
        _env_file=None,
        env="test",
        log_level="WARNING",
        database_url=pg_migrated_url,
        outbox_worker_enabled=True,
        outbox_poll_interval_seconds=0.05,
        outbox_shutdown_timeout_seconds=5.0,
        api_bearer_token=SecretStr("pg-bg-worker-bearer-token-123456"),
    )
    app = create_app(settings=runtime_settings)

    now_iso = datetime.now(UTC).isoformat()
    conversation_id = f"conv-bg-{uuid4().hex[:8]}"
    payload: dict[str, Any] = {
        "source_system": "r3-bg-worker-test",
        "conversation_id": conversation_id,
        "agent_id": "agent-bg-1",
        "event_type": "conversation.started",
        "occurred_at": now_iso,
        "turns": [
            {
                "turn_index": 0,
                "speaker": "caller",
                "text": "Please verify my account details.",
                "timestamp_utc": now_iso,
            }
        ],
        "metadata": {"source": "r3-bg-worker-test"},
    }

    inspect_engine: AsyncEngine = build_async_engine(runtime_settings)
    try:
        inspect_sf = build_session_factory(inspect_engine)

        async with app.router.lifespan_context(app):
            worker = app.state.outbox_worker
            runtime_engine = app.state.db_engine
            audit_service = app.state.audit_service
            assert worker is not None
            assert runtime_engine is not None
            assert audit_service is not None
            assert worker.is_running is True

            transport = ASGITransport(app=app)
            async with AsyncClient(transport=transport, base_url="http://testserver") as client:
                ingest_resp = await client.post(
                    "/v1/events",
                    json=payload,
                    headers={
                        "Authorization": "Bearer pg-bg-worker-bearer-token-123456",
                        "X-Idempotency-Key": f"bg-idem-{uuid4().hex}",
                    },
                )
                assert ingest_resp.status_code == 202
                body = ingest_resp.json()
                assert body["conversation_id"] == conversation_id

            async with inspect_sf() as session:
                ingestion_row = (
                    await session.execute(
                        select(IngestionEventORM).where(
                            IngestionEventORM.conversation_id == conversation_id
                        )
                    )
                ).scalar_one()
            assert str(ingestion_row.id) == body["event_id"]

            # Wait for background OutboxWorker loop (never call run_once_and_drain())
            terminal_outbox = await _wait_for_outbox_terminal_status(
                session_factory=inspect_sf,
                ingestion_event_id=ingestion_row.id,
            )
            assert terminal_outbox.status == OutboxStatus.COMPLETED.value
            assert str(terminal_outbox.id) == body["outbox_event_id"]
            assert terminal_outbox.processed_at is not None

            # Verify durable processing receipt was recorded for the processed event
            async with inspect_sf() as session:
                receipt_rows = (
                    (
                        await session.execute(
                            select(OutboxProcessingReceiptORM).where(
                                OutboxProcessingReceiptORM.ingestion_event_id == ingestion_row.id,
                                OutboxProcessingReceiptORM.outbox_event_id == terminal_outbox.id,
                            )
                        )
                    )
                    .scalars()
                    .all()
                )
                conv_rows = (
                    (
                        await session.execute(
                            select(ConversationORM).where(
                                ConversationORM.conversation_id == conversation_id
                            )
                        )
                    )
                    .scalars()
                    .all()
                )
            assert len(receipt_rows) == 1
            assert len(conv_rows) == 1

            report = await audit_service.verify_chain()
            assert report.valid is True
            assert report.checked_records >= 2

        # Lifespan exited: verify graceful worker stop, state cleanup, and engine disposal
        assert worker.is_running is False
        assert worker._dispatcher_task is None
        assert len(worker._active_tasks) == 0
        assert app.state.runtime_container is None
        assert app.state.outbox_worker is None
        assert app.state.db_engine is None
        assert runtime_engine.pool.checkedout() == 0
        assert not any(
            not task.done() and "OutboxWorker." in repr(task.get_coro())
            for task in asyncio.all_tasks()
        )
    finally:
        await inspect_engine.dispose()
