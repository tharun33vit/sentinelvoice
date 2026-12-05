"""Real PostgreSQL integration tests for durable hash-chained audit persistence."""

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
from sqlalchemy import func, select, text, update
from sqlalchemy.ext.asyncio import AsyncEngine

from sentinelvoice.audit import (
    GENESIS_HASH,
    AuditActorType,
    AuditChainFailureReason,
    AuditEntryInput,
    AuditEventCategory,
    AuditTrailService,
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
        pytest.skip("PostgreSQL audit tests skipped: SENTINELVOICE_TEST_DATABASE_URL is not set.")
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
async def pg_audit_engine() -> AsyncIterator[AsyncEngine]:
    """Provision clean PostgreSQL schema through migration 0005."""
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


@pytest.mark.integration
@pytest.mark.postgres
async def test_pg_audit_persistence_chain_advancement_queries_and_verification(
    pg_audit_engine: AsyncEngine,
) -> None:
    """Sequential writes advance PostgreSQL chain head atomically and verify cleanly."""
    session_factory = build_session_factory(pg_audit_engine)
    repo = PostgresAuditRepository(session_factory)
    service = AuditTrailService(repository=repo)
    now = datetime(2026, 12, 4, 15, 0, 0, tzinfo=UTC)

    res1 = await service.record_event(
        AuditEntryInput(
            event_id=uuid4(),
            conversation_id="conv-pg-1",
            event_type=AuditEventCategory.INGESTION_ACCEPTED,
            actor_type=AuditActorType.EXTERNAL_SYSTEM,
            actor_reference="gateway-a",
            reason_code="INGESTION_ACCEPTED",
            structured_evidence={"turn_count": 2},
            occurred_at=now,
            correlation_id="corr-pg-alpha",
            idempotency_key="pg-audit-1",
        )
    )
    res2 = await service.record_event(
        AuditEntryInput(
            event_id=uuid4(),
            conversation_id="conv-pg-1",
            event_type=AuditEventCategory.POLICY_EVALUATED,
            actor_type=AuditActorType.POLICY_ENGINE,
            actor_reference="agent-pg-1",
            action_category="financial_transaction",
            decision_outcome="block",
            policy_version="v1.0.0",
            reason_code="MISSING_VERIFICATION",
            structured_evidence={"api_key": "should-be-masked", "rule": "POL-FIN-001"},
            occurred_at=now + timedelta(seconds=1),
            correlation_id="corr-pg-alpha",
            idempotency_key="pg-audit-2",
        )
    )
    res3 = await service.record_event(
        AuditEntryInput(
            event_id=uuid4(),
            conversation_id="conv-pg-2",
            event_type=AuditEventCategory.CONVERSATION_COMPLETED,
            actor_type=AuditActorType.INVARIANT_ENGINE,
            actor_reference="agent-pg-2",
            reason_code="CONVERSATION_COMPLETED",
            structured_evidence={"final_state": "completed"},
            occurred_at=now + timedelta(seconds=2),
            correlation_id="corr-pg-beta",
            idempotency_key="pg-audit-3",
        )
    )

    assert res1.record.chain_sequence == 1
    assert res1.record.previous_hash == GENESIS_HASH
    assert res2.record.chain_sequence == 2
    assert res2.record.previous_hash == res1.record.record_hash
    assert res2.record.structured_evidence["api_key"] == "[REDACTED]"
    assert res3.record.chain_sequence == 3
    assert res3.record.previous_hash == res2.record.record_hash

    async with session_factory() as session:
        head = (
            await session.execute(
                select(AuditChainHeadORM).where(AuditChainHeadORM.chain_id == "global")
            )
        ).scalar_one()
        assert head.head_sequence == 3
        assert head.head_hash == res3.record.record_hash

    conv_records = await service.get_conversation_audit_trail("conv-pg-1")
    assert [r.chain_sequence for r in conv_records] == [1, 2]

    corr_records = await service.get_correlation_audit_trail("corr-pg-beta")
    assert [r.chain_sequence for r in corr_records] == [3]

    full_verify = await service.verify_chain()
    assert full_verify.valid is True
    assert full_verify.checked_records == 3

    ckpt_verify = await service.verify_chain(from_sequence=2)
    assert ckpt_verify.valid is True
    assert ckpt_verify.checked_records == 2

    # Direct DB tampering is detected immediately by verification
    async with session_factory() as session:
        async with session.begin():
            await session.execute(
                update(AuditRecordORM)
                .where(AuditRecordORM.chain_sequence == 2)
                .values(reason_code="DB_ADMIN_TAMPERED")
            )

    tampered_verify = await service.verify_chain()
    assert tampered_verify.valid is False
    assert tampered_verify.first_invalid is not None
    assert tampered_verify.first_invalid.chain_sequence == 2
    assert (
        tampered_verify.first_invalid.reason_code == AuditChainFailureReason.PAYLOAD_DIGEST_MISMATCH
    )


@pytest.mark.integration
@pytest.mark.postgres
async def test_pg_audit_rollback_and_idempotency_conflict(pg_audit_engine: AsyncEngine) -> None:
    """Failed writes roll back chain head; duplicates dedup; conflicts raise ConflictError."""
    session_factory = build_session_factory(pg_audit_engine)
    repo = PostgresAuditRepository(session_factory)
    service = AuditTrailService(repository=repo)
    now = datetime(2026, 12, 4, 15, 30, 0, tzinfo=UTC)

    # First failed insert due to non-existent FK ingestion_event_id must roll back cleanly
    with pytest.raises(DatabaseUnavailableError):
        await service.record_event(
            AuditEntryInput(
                event_id=uuid4(),
                conversation_id="conv-fk-fail",
                ingestion_event_id=uuid4(),
                event_type=AuditEventCategory.INGESTION_ACCEPTED,
                actor_type=AuditActorType.INGESTION_GATEWAY,
                actor_reference="gw-1",
                reason_code="FK_SHOULD_FAIL",
                structured_evidence={"ok": False},
                occurred_at=now,
                correlation_id="corr-fk",
                idempotency_key="fk-fail-key",
            )
        )

    async with session_factory() as session:
        head = (
            await session.execute(
                select(AuditChainHeadORM).where(AuditChainHeadORM.chain_id == "global")
            )
        ).scalar_one()
        count = (
            await session.execute(select(func.count()).select_from(AuditRecordORM))
        ).scalar_one()
        assert head.head_sequence == 0
        assert head.head_hash == GENESIS_HASH
        assert count == 0

    event_uuid = uuid4()
    entry = AuditEntryInput(
        event_id=event_uuid,
        conversation_id="conv-idem",
        event_type=AuditEventCategory.ACTION_ALLOWED,
        actor_type=AuditActorType.POLICY_ENGINE,
        actor_reference="agent-1",
        reason_code="POLICY_ALLOW",
        structured_evidence={"policy": "POL-ALLOW-001"},
        occurred_at=now,
        correlation_id="corr-idem",
        idempotency_key="pg-idem-key",
    )
    first = await service.record_event(entry)
    assert first.deduplicated is False
    assert first.record.chain_sequence == 1

    # Replay with different clock timestamp still deduplicates without advancing head
    replay_service = AuditTrailService(repository=repo, clock=lambda: now + timedelta(minutes=1))
    replay = await replay_service.record_event(entry)
    assert replay.deduplicated is True
    assert replay.record.audit_id == first.record.audit_id

    # Conflicting payload under same idempotency_key raises AuditConflictError
    conflicting = entry.model_copy(update={"reason_code": "CONFLICTING_REASON"})
    with pytest.raises(AuditConflictError):
        await service.record_event(conflicting)

    async with session_factory() as session:
        head = (
            await session.execute(
                select(AuditChainHeadORM).where(AuditChainHeadORM.chain_id == "global")
            )
        ).scalar_one()
        count = (
            await session.execute(select(func.count()).select_from(AuditRecordORM))
        ).scalar_one()
        assert head.head_sequence == 1
        assert count == 1
