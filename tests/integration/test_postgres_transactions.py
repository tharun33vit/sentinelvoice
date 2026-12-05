"""Real PostgreSQL integration tests for shared AsyncSession transactions (Stage R1)."""

import asyncio
import os
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest
import pytest_asyncio
from alembic import command
from alembic.config import Config
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncEngine

from sentinelvoice.audit import (
    GENESIS_HASH,
    AuditActorType,
    AuditEntryInput,
    AuditEventCategory,
    AuditTrailService,
)
from sentinelvoice.config.settings import Settings
from sentinelvoice.domain.errors import AuditSanitizationError, DatabaseUnavailableError
from sentinelvoice.domain.models import (
    ConversationTurn,
    EventType,
    NormalizedConversationEvent,
    SpeakerRole,
)
from sentinelvoice.invariant_engine.models import ConversationState
from sentinelvoice.persistence import (
    AuditChainHeadORM,
    AuditRecordORM,
    ConversationORM,
    ConversationStateTransitionORM,
    IngestionEventORM,
    OutboxEventORM,
    PostgresAuditRepository,
    PostgresConversationRepository,
    PostgresIngestionRepository,
    PostgresUnitOfWork,
    build_async_engine,
    build_session_factory,
)

_REPO_ROOT = Path(__file__).resolve().parents[2]


def _get_test_db_url() -> str:
    url = os.environ.get("SENTINELVOICE_TEST_DATABASE_URL", "").strip()
    if not url:
        pytest.skip(
            "PostgreSQL transaction tests skipped: SENTINELVOICE_TEST_DATABASE_URL is not set."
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
async def pg_tx_engine() -> AsyncIterator[AsyncEngine]:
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


def _make_event(*, conversation_id: str, idem_key: str) -> NormalizedConversationEvent:
    now = datetime(2026, 12, 4, 17, 50, 0, tzinfo=UTC)
    return NormalizedConversationEvent(
        event_id=uuid4(),
        source_system="pg-tx-test",
        idempotency_key=idem_key,
        conversation_id=conversation_id,
        agent_id="agent-pg-tx",
        event_type=EventType.CONVERSATION_STARTED,
        occurred_at_utc=now,
        received_at_utc=now,
        payload_digest="b" * 64,
        turns=(
            ConversationTurn(
                turn_index=0,
                speaker=SpeakerRole.CALLER,
                text="Shared transaction verification turn.",
                original_text="Shared transaction verification turn.",
                timestamp_utc=now,
            ),
        ),
    )


@pytest.mark.integration
@pytest.mark.postgres
async def test_pg_shared_transaction_commits_ingestion_and_audit_atomically(
    pg_tx_engine: AsyncEngine,
) -> None:
    """Ingestion + Outbox + Audit append commit together on one PostgreSQL AsyncSession."""
    session_factory = build_session_factory(pg_tx_engine)
    uow = PostgresUnitOfWork(session_factory)
    ingestion_repo = PostgresIngestionRepository(session_factory)
    audit_repo = PostgresAuditRepository(session_factory)
    audit_service = AuditTrailService(repository=audit_repo)
    now = datetime(2026, 12, 4, 17, 50, 0, tzinfo=UTC)

    event = _make_event(conversation_id="conv-pg-tx-commit", idem_key="tx-commit-1")
    outbox_id = uuid4()

    async with uow.transaction() as session:
        receipt = await ingestion_repo.persist_event_and_outbox(
            event=event,
            outbox_id=outbox_id,
            session=session,
        )
        audit_res = await audit_service.record_event(
            AuditEntryInput(
                event_id=receipt.event_id,
                conversation_id=receipt.conversation_id,
                ingestion_event_id=receipt.event_id,
                outbox_event_id=receipt.outbox_event_id,
                event_type=AuditEventCategory.INGESTION_ACCEPTED,
                actor_type=AuditActorType.EXTERNAL_SYSTEM,
                actor_reference="pg-tx-test",
                reason_code="INGESTION_ACCEPTED",
                structured_evidence={"turn_count": 1},
                occurred_at=now,
                correlation_id=receipt.conversation_id,
                idempotency_key=f"tx-audit:{receipt.event_id}",
            ),
            session=session,
        )
        assert audit_res.record.chain_sequence == 1

    async with session_factory() as session:
        ingest_cnt = (
            await session.execute(select(func.count()).select_from(IngestionEventORM))
        ).scalar_one()
        outbox_cnt = (
            await session.execute(select(func.count()).select_from(OutboxEventORM))
        ).scalar_one()
        audit_cnt = (
            await session.execute(select(func.count()).select_from(AuditRecordORM))
        ).scalar_one()
        head = (
            await session.execute(
                select(AuditChainHeadORM).where(AuditChainHeadORM.chain_id == "global")
            )
        ).scalar_one()

        assert ingest_cnt == 1
        assert outbox_cnt == 1
        assert audit_cnt == 1
        assert head.head_sequence == 1

    verify = await audit_service.verify_chain()
    assert verify.valid is True
    assert verify.checked_records == 1


@pytest.mark.integration
@pytest.mark.postgres
async def test_pg_shared_transaction_audit_failure_rolls_back_all_writes(
    pg_tx_engine: AsyncEngine,
) -> None:
    """Audit append failure rolls back ingestion, outbox, and conversation writes."""
    session_factory = build_session_factory(pg_tx_engine)
    uow = PostgresUnitOfWork(session_factory)
    ingestion_repo = PostgresIngestionRepository(session_factory)
    conv_repo = PostgresConversationRepository(session_factory)
    audit_service = AuditTrailService(repository=PostgresAuditRepository(session_factory))
    now = datetime(2026, 12, 4, 17, 52, 0, tzinfo=UTC)

    # 1. Fail on audit FK error after ingestion + conversation creation
    with pytest.raises(DatabaseUnavailableError):
        async with uow.transaction() as session:
            await ingestion_repo.persist_event_and_outbox(
                event=_make_event(conversation_id="conv-pg-tx-rb", idem_key="tx-rb-1"),
                outbox_id=uuid4(),
                session=session,
            )
            await conv_repo.create_conversation_atomic(
                conversation_id="conv-pg-tx-rb",
                agent_id="agent-pg-tx",
                triggering_event_id=uuid4(),
                occurred_at_utc=now,
                session=session,
            )
            await audit_service.record_event(
                AuditEntryInput(
                    event_id=uuid4(),
                    conversation_id="conv-pg-tx-rb",
                    ingestion_event_id=uuid4(),  # Non-existent FK -> fails inside DB TX
                    event_type=AuditEventCategory.CONVERSATION_STATE_CHANGED,
                    actor_type=AuditActorType.INVARIANT_ENGINE,
                    actor_reference="agent-pg-tx",
                    reason_code="CREATED",
                    structured_evidence={"state_version": 1},
                    occurred_at=now,
                    correlation_id="conv-pg-tx-rb",
                    idempotency_key="tx-rb-audit-fk",
                ),
                session=session,
            )

    # 2. Fail on AuditSanitizationError after valid DB inserts -> must still roll back everything
    with pytest.raises(AuditSanitizationError):
        async with uow.transaction() as session:
            await conv_repo.create_conversation_atomic(
                conversation_id="conv-pg-tx-rb-2",
                agent_id="agent-pg-tx",
                triggering_event_id=uuid4(),
                occurred_at_utc=now,
                session=session,
            )
            await audit_service.record_event(
                AuditEntryInput(
                    event_id=uuid4(),
                    conversation_id="conv-pg-tx-rb-2",
                    event_type=AuditEventCategory.CONVERSATION_STATE_CHANGED,
                    actor_type=AuditActorType.INVARIANT_ENGINE,
                    actor_reference="agent-pg-tx",
                    reason_code="CREATED",
                    structured_evidence={"bad": float("nan")},
                    occurred_at=now,
                    correlation_id="conv-pg-tx-rb-2",
                    idempotency_key="tx-rb-audit-san",
                ),
                session=session,
            )

    async with session_factory() as session:
        assert (
            await session.execute(select(func.count()).select_from(IngestionEventORM))
        ).scalar_one() == 0
        assert (
            await session.execute(select(func.count()).select_from(OutboxEventORM))
        ).scalar_one() == 0
        assert (
            await session.execute(select(func.count()).select_from(ConversationORM))
        ).scalar_one() == 0
        assert (
            await session.execute(select(func.count()).select_from(ConversationStateTransitionORM))
        ).scalar_one() == 0
        assert (
            await session.execute(select(func.count()).select_from(AuditRecordORM))
        ).scalar_one() == 0
        head = (
            await session.execute(
                select(AuditChainHeadORM).where(AuditChainHeadORM.chain_id == "global")
            )
        ).scalar_one()
        assert head.head_sequence == 0
        assert head.head_hash == GENESIS_HASH


@pytest.mark.integration
@pytest.mark.postgres
async def test_pg_standalone_and_shared_conversation_cas_transactions(
    pg_tx_engine: AsyncEngine,
) -> None:
    """Standalone create works, shared CAS + audit commits atomically, failed TX rolls back."""
    session_factory = build_session_factory(pg_tx_engine)
    uow = PostgresUnitOfWork(session_factory)
    conv_repo = PostgresConversationRepository(session_factory)
    audit_service = AuditTrailService(repository=PostgresAuditRepository(session_factory))
    now = datetime(2026, 12, 4, 17, 55, 0, tzinfo=UTC)

    # Standalone create (session=None)
    created = await conv_repo.create_conversation_atomic(
        conversation_id="conv-pg-cas-tx",
        agent_id="agent-pg-tx",
        triggering_event_id=uuid4(),
        occurred_at_utc=now,
    )
    assert created.aggregate.state_version == 1

    # Shared CAS transition + audit commit together
    async with uow.transaction() as session:
        advanced = await conv_repo.apply_transition_cas(
            conversation_id="conv-pg-cas-tx",
            expected_state_version=1,
            new_state=ConversationState.ACTIVE,
            last_processed_turn_index=0,
            caller_verified=True,
            disclosure_provided=True,
            explicit_confirmation=False,
            escalation_requested=False,
            triggering_event_id=uuid4(),
            transition_reason_code="ACTIVATED",
            occurred_at_utc=now,
            session=session,
        )
        await audit_service.record_event(
            AuditEntryInput(
                event_id=uuid4(),
                conversation_id="conv-pg-cas-tx",
                event_type=AuditEventCategory.CONVERSATION_STATE_CHANGED,
                actor_type=AuditActorType.INVARIANT_ENGINE,
                actor_reference="agent-pg-tx",
                reason_code="ACTIVATED",
                structured_evidence={"state_version": advanced.aggregate.state_version},
                occurred_at=now,
                correlation_id="conv-pg-cas-tx",
                idempotency_key="conv-cas-tx-v2",
            ),
            session=session,
        )

    agg = await conv_repo.get_aggregate("conv-pg-cas-tx")
    assert agg is not None and agg.state_version == 2

    # Failure after second CAS rolls back CAS + audit cleanly
    with pytest.raises(RuntimeError, match="forced failure"):
        async with uow.transaction() as session:
            await conv_repo.apply_transition_cas(
                conversation_id="conv-pg-cas-tx",
                expected_state_version=2,
                new_state=ConversationState.COMPLETED,
                last_processed_turn_index=0,
                caller_verified=True,
                disclosure_provided=True,
                explicit_confirmation=False,
                escalation_requested=False,
                triggering_event_id=uuid4(),
                transition_reason_code="COMPLETED",
                occurred_at_utc=now,
                session=session,
            )
            await audit_service.record_event(
                AuditEntryInput(
                    event_id=uuid4(),
                    conversation_id="conv-pg-cas-tx",
                    event_type=AuditEventCategory.CONVERSATION_COMPLETED,
                    actor_type=AuditActorType.INVARIANT_ENGINE,
                    actor_reference="agent-pg-tx",
                    reason_code="COMPLETED",
                    structured_evidence={"state_version": 3},
                    occurred_at=now,
                    correlation_id="conv-pg-cas-tx",
                    idempotency_key="conv-cas-tx-v3",
                ),
                session=session,
            )
            raise RuntimeError("forced failure after writes")

    agg_after = await conv_repo.get_aggregate("conv-pg-cas-tx")
    assert agg_after is not None
    assert agg_after.state_version == 2
    assert agg_after.current_state == ConversationState.ACTIVE
    audit_rows = await audit_service.get_conversation_audit_trail("conv-pg-cas-tx")
    assert len(audit_rows) == 1
    assert audit_rows[0].chain_sequence == 1
    assert (await audit_service.verify_chain()).valid is True
