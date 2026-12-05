"""Real PostgreSQL concurrency tests for hash-chained audit serialization & duplicate races."""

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
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncEngine

from sentinelvoice.audit import (
    AuditActorType,
    AuditEntryInput,
    AuditEventCategory,
    AuditTrailService,
    AuditWriteResult,
)
from sentinelvoice.config.settings import Settings
from sentinelvoice.domain.errors import AuditConflictError, DatabaseUnavailableError
from sentinelvoice.persistence.engine import build_async_engine, build_session_factory
from sentinelvoice.persistence.models import AuditChainHeadORM, AuditRecordORM
from sentinelvoice.persistence.repositories import PostgresAuditRepository

_REPO_ROOT = Path(__file__).resolve().parents[2]


def _get_test_db_url() -> str:
    url = os.environ.get("SENTINELVOICE_TEST_DATABASE_URL", "").strip()
    if not url:
        pytest.skip(
            "PostgreSQL audit concurrency tests skipped: "
            "SENTINELVOICE_TEST_DATABASE_URL is not set."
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
async def pg_audit_concurrency_engine() -> AsyncIterator[AsyncEngine]:
    """Provision clean PostgreSQL schema through migration 0005 for concurrency tests."""
    db_url = _get_test_db_url()
    settings = Settings(
        _env_file=None,
        env="test",
        database_url=db_url,
        db_pool_size=25,
        db_max_overflow=15,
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


@pytest.mark.concurrency
@pytest.mark.postgres
async def test_concurrent_unique_audit_appends_serialize_cleanly(
    pg_audit_concurrency_engine: AsyncEngine,
) -> None:
    """15 parallel unique audit appends serialize to gapless 1..15 hash chain."""
    session_factory = build_session_factory(pg_audit_concurrency_engine)
    repo = PostgresAuditRepository(session_factory)
    service = AuditTrailService(repository=repo)
    now = datetime(2026, 12, 4, 16, 0, 0, tzinfo=UTC)

    async def _append(i: int) -> AuditWriteResult:
        return await service.record_event(
            AuditEntryInput(
                event_id=uuid4(),
                conversation_id=f"conv-conc-{i % 3}",
                event_type=AuditEventCategory.POLICY_EVALUATED,
                actor_type=AuditActorType.POLICY_ENGINE,
                actor_reference=f"worker-{i}",
                reason_code=f"RULE_{i}",
                structured_evidence={"worker_idx": i},
                occurred_at=now + timedelta(milliseconds=i),
                correlation_id="corr-conc-batch",
                idempotency_key=f"conc-unique-{i}",
            )
        )

    results = await asyncio.gather(*(_append(i) for i in range(15)))
    assert all(not r.deduplicated for r in results)
    sequences = sorted(r.record.chain_sequence for r in results)
    assert sequences == list(range(1, 16))

    report = await service.verify_chain()
    assert report.valid is True
    assert report.checked_records == 15
    assert report.end_sequence == 15

    async with session_factory() as session:
        head = (
            await session.execute(
                select(AuditChainHeadORM).where(AuditChainHeadORM.chain_id == "global")
            )
        ).scalar_one()
        assert head.head_sequence == 15


@pytest.mark.concurrency
@pytest.mark.postgres
async def test_concurrent_duplicate_and_failing_writes_preserve_chain(
    pg_audit_concurrency_engine: AsyncEngine,
) -> None:
    """Simultaneous duplicate races, conflicts, and failed inserts keep DB chain gapless."""
    session_factory = build_session_factory(pg_audit_concurrency_engine)
    repo = PostgresAuditRepository(session_factory)
    service = AuditTrailService(repository=repo)
    now = datetime(2026, 12, 4, 16, 15, 0, tzinfo=UTC)
    shared_event_id = uuid4()

    shared_entry = AuditEntryInput(
        event_id=shared_event_id,
        conversation_id="conv-race",
        event_type=AuditEventCategory.ACTION_BLOCKED,
        actor_type=AuditActorType.POLICY_ENGINE,
        actor_reference="agent-race",
        reason_code="RACE_BLOCK",
        structured_evidence={"rule": "POL-RACE"},
        occurred_at=now,
        correlation_id="corr-race",
        idempotency_key="shared-race-key",
    )

    dup_results = await asyncio.gather(*(service.record_event(shared_entry) for _ in range(10)))
    created = [r for r in dup_results if not r.deduplicated]
    deduped = [r for r in dup_results if r.deduplicated]
    assert len(created) == 1
    assert len(deduped) == 9
    assert created[0].record.chain_sequence == 1

    # Mix valid unique appends, conflicting duplicates, and invalid FK failures concurrently
    async def _mixed(idx: int) -> str:
        if idx % 3 == 0:
            # Forced FK failure
            try:
                await service.record_event(
                    AuditEntryInput(
                        event_id=uuid4(),
                        conversation_id="conv-race",
                        ingestion_event_id=uuid4(),
                        event_type=AuditEventCategory.INGESTION_ACCEPTED,
                        actor_type=AuditActorType.INGESTION_GATEWAY,
                        actor_reference="gw-race",
                        reason_code="FK_FAIL",
                        structured_evidence={"idx": idx},
                        occurred_at=now,
                        correlation_id="corr-race",
                        idempotency_key=f"race-fk-fail-{idx}",
                    )
                )
            except DatabaseUnavailableError:
                return "fk_failed"
            return "unexpected"

        if idx % 3 == 1:
            # Conflicting payload under already-committed idempotency_key
            try:
                await service.record_event(
                    shared_entry.model_copy(update={"reason_code": f"CONFLICT_{idx}"})
                )
            except AuditConflictError:
                return "conflict"
            return "unexpected"

        await service.record_event(
            AuditEntryInput(
                event_id=uuid4(),
                conversation_id="conv-race",
                event_type=AuditEventCategory.CONVERSATION_COMPLETED,
                actor_type=AuditActorType.INVARIANT_ENGINE,
                actor_reference="agent-race",
                reason_code=f"VALID_{idx}",
                structured_evidence={"idx": idx},
                occurred_at=now,
                correlation_id="corr-race",
                idempotency_key=f"race-valid-{idx}",
            )
        )
        return "committed"

    outcomes = await asyncio.gather(*(_mixed(i) for i in range(12)))
    assert outcomes.count("fk_failed") == 4
    assert outcomes.count("conflict") == 4
    assert outcomes.count("committed") == 4

    async with session_factory() as session:
        count = (
            await session.execute(select(func.count()).select_from(AuditRecordORM))
        ).scalar_one()
        head = (
            await session.execute(
                select(AuditChainHeadORM).where(AuditChainHeadORM.chain_id == "global")
            )
        ).scalar_one()
        # 1 from shared_entry + 4 valid from mixed = 5
        assert count == 5
        assert head.head_sequence == 5

    verify_report = await service.verify_chain()
    assert verify_report.valid is True
    assert verify_report.checked_records == 5
