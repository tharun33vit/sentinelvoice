"""Real PostgreSQL integration tests for Stage R2 fail-closed audit enforcement."""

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
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from sentinelvoice.audit import (
    GENESIS_HASH,
    AuditChainVerificationReport,
    AuditEntryInput,
    AuditEventCategory,
    AuditTrailService,
    AuditWriteResult,
    DurableAuditRecord,
)
from sentinelvoice.config.settings import Settings
from sentinelvoice.domain.errors import DatabaseUnavailableError
from sentinelvoice.ingestion.interfaces import RawConversationPayload
from sentinelvoice.ingestion.service import EventIngestionService
from sentinelvoice.invariant_engine import (
    ConversationState,
    ConversationStateService,
    ConversationTransitionRequest,
    TrustedSignalSource,
    TrustedStateSignals,
)
from sentinelvoice.normalization.normalizer import DeterministicEventNormalizer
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
from sentinelvoice.policy_engine import (
    ActionCategory,
    AgentAction,
    DeterministicSafetyPolicyEvaluator,
    build_default_policy_registry,
)

_REPO_ROOT = Path(__file__).resolve().parents[2]


def _get_test_db_url() -> str:
    url = os.environ.get("SENTINELVOICE_TEST_DATABASE_URL", "").strip()
    if not url:
        pytest.skip(
            "PostgreSQL fail-closed audit tests skipped: "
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
async def pg_fc_engine() -> AsyncIterator[AsyncEngine]:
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


class _FaultInjectingAuditService:
    """Delegates to real AuditTrailService, failing deterministically after business flush."""

    def __init__(
        self,
        delegate: AuditTrailService,
        *,
        fail_on_category: AuditEventCategory,
        exception: Exception,
    ) -> None:
        self._delegate = delegate
        self._fail_on = fail_on_category
        self._exc = exception
        self.fault_triggered = False

    async def record_event(
        self,
        entry: AuditEntryInput,
        *,
        session: AsyncSession | None = None,
    ) -> AuditWriteResult:
        if entry.event_type == self._fail_on:
            # Verify business row already flushed into this caller-owned PostgreSQL transaction!
            assert session is not None
            self.fault_triggered = True
            raise self._exc
        return await self._delegate.record_event(entry, session=session)

    async def get_conversation_audit_trail(
        self, conversation_id: str
    ) -> tuple[DurableAuditRecord, ...]:
        return await self._delegate.get_conversation_audit_trail(conversation_id)

    async def get_correlation_audit_trail(
        self, correlation_id: str
    ) -> tuple[DurableAuditRecord, ...]:
        return await self._delegate.get_correlation_audit_trail(correlation_id)

    async def verify_chain(
        self, *, from_sequence: int | None = None, limit: int | None = None
    ) -> AuditChainVerificationReport:
        return await self._delegate.verify_chain(from_sequence=from_sequence, limit=limit)


@pytest.mark.integration
@pytest.mark.postgres
async def test_pg_ingestion_audit_failure_after_flush_rolls_back_ingestion_and_outbox(
    pg_fc_engine: AsyncEngine,
) -> None:
    """Failure during INGESTION_ACCEPTED after business flush rolls back all tables."""
    session_factory = build_session_factory(pg_fc_engine)
    uow = PostgresUnitOfWork(session_factory)
    real_audit = AuditTrailService(repository=PostgresAuditRepository(session_factory))
    faulty_audit = _FaultInjectingAuditService(
        real_audit,
        fail_on_category=AuditEventCategory.INGESTION_ACCEPTED,
        exception=DatabaseUnavailableError(),
    )

    ing_service = EventIngestionService(
        normalizer=DeterministicEventNormalizer(),
        repository=PostgresIngestionRepository(session_factory),
        max_transcript_turns=50,
        audit_service=faulty_audit,  # type: ignore[arg-type]
        unit_of_work=uow,
    )
    payload = RawConversationPayload.model_validate(
        {
            "source_system": "pg-fc-gw",
            "conversation_id": "conv-pg-fc-ing",
            "agent_id": "agent-pg-fc",
            "event_type": "conversation.started",
            "occurred_at": "2026-12-04T18:20:00Z",
            "turns": [
                {
                    "turn_index": 0,
                    "speaker": "caller",
                    "text": "Start call",
                    "timestamp_utc": "2026-12-04T18:20:00Z",
                }
            ],
        }
    )

    with pytest.raises(DatabaseUnavailableError):
        await ing_service.ingest(idempotency_key="fc-ing-1", payload=payload)

    assert faulty_audit.fault_triggered is True

    async with session_factory() as session:
        assert (
            await session.execute(select(func.count()).select_from(IngestionEventORM))
        ).scalar_one() == 0
        assert (
            await session.execute(select(func.count()).select_from(OutboxEventORM))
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
async def test_pg_action_allowed_audit_failure_after_flush_rolls_back_state_and_history(
    pg_fc_engine: AsyncEngine,
) -> None:
    """Failure during ACTION_ALLOWED after CAS flush rolls back conversation state & history."""
    session_factory = build_session_factory(pg_fc_engine)
    uow = PostgresUnitOfWork(session_factory)
    real_audit = AuditTrailService(repository=PostgresAuditRepository(session_factory))
    faulty_audit = _FaultInjectingAuditService(
        real_audit,
        fail_on_category=AuditEventCategory.ACTION_ALLOWED,
        exception=DatabaseUnavailableError(),
    )
    conv_repo = PostgresConversationRepository(session_factory)
    service = ConversationStateService(
        repository=conv_repo,
        policy_evaluator=DeterministicSafetyPolicyEvaluator(
            build_default_policy_registry("v1.0.0")
        ),
        audit_service=faulty_audit,  # type: ignore[arg-type]
        unit_of_work=uow,
    )
    now = datetime(2026, 12, 4, 18, 25, 0, tzinfo=UTC)

    await service.process_transition(
        ConversationTransitionRequest(
            conversation_id="conv-pg-fc-state",
            agent_id="agent-pg-fc",
            triggering_event_id=uuid4(),
            target_state=ConversationState.CREATED,
            transition_reason_code="CONVERSATION_CREATED",
            occurred_at_utc=now,
            kind="create",
        )
    )

    with pytest.raises(DatabaseUnavailableError):
        await service.process_transition(
            ConversationTransitionRequest(
                conversation_id="conv-pg-fc-state",
                agent_id="agent-pg-fc",
                triggering_event_id=uuid4(),
                target_state=ConversationState.ACTIVE,
                transition_reason_code="SENSITIVE_ACTION",
                turn_indices=(0,),
                trusted_signals=TrustedStateSignals(
                    signal_source=TrustedSignalSource.TRUSTED_PLATFORM_EVENT,
                    caller_verified=True,
                    disclosure_provided=True,
                    explicit_confirmation=True,
                ),
                agent_action=AgentAction(
                    action_id="q-pg-fc",
                    category=ActionCategory.INFORMATIONAL_QUERY,
                ),
                occurred_at_utc=now + timedelta(seconds=1),
                kind="advance",
            )
        )

    assert faulty_audit.fault_triggered is True
    agg = await conv_repo.get_aggregate("conv-pg-fc-state")
    assert agg is not None
    assert agg.current_state == ConversationState.CREATED
    assert agg.state_version == 1

    history = await conv_repo.get_transition_history("conv-pg-fc-state")
    assert len(history) == 1

    async with session_factory() as session:
        audit_rows = (
            await session.execute(select(func.count()).select_from(AuditRecordORM))
        ).scalar_one()
        assert audit_rows == 1  # Only initial CREATED CONVERSATION_STATE_CHANGED exists
    assert (await real_audit.verify_chain()).valid is True
    _ = (ConversationORM, ConversationStateTransitionORM)


@pytest.mark.integration
@pytest.mark.postgres
async def test_pg_atomic_commit_and_duplicate_replay_idempotency(
    pg_fc_engine: AsyncEngine,
) -> None:
    """Committed operations persist business + audit atomically; duplicate replay skips audit."""
    session_factory = build_session_factory(pg_fc_engine)
    uow = PostgresUnitOfWork(session_factory)
    audit_service = AuditTrailService(repository=PostgresAuditRepository(session_factory))
    ing_service = EventIngestionService(
        normalizer=DeterministicEventNormalizer(),
        repository=PostgresIngestionRepository(session_factory),
        max_transcript_turns=50,
        audit_service=audit_service,
        unit_of_work=uow,
    )
    payload = RawConversationPayload.model_validate(
        {
            "source_system": "pg-fc-gw",
            "conversation_id": "conv-pg-fc-ok",
            "agent_id": "agent-pg-fc",
            "event_type": "conversation.started",
            "occurred_at": "2026-12-04T18:30:00Z",
            "turns": [
                {
                    "turn_index": 0,
                    "speaker": "caller",
                    "text": "Confirm transfer",
                    "timestamp_utc": "2026-12-04T18:30:00Z",
                }
            ],
        }
    )

    r1 = await ing_service.ingest(idempotency_key="ok-idem-1", payload=payload)
    r2 = await ing_service.ingest(idempotency_key="ok-idem-1", payload=payload)
    assert not r1.deduplicated
    assert r2.deduplicated

    conv_service = ConversationStateService(
        repository=PostgresConversationRepository(session_factory),
        policy_evaluator=DeterministicSafetyPolicyEvaluator(
            build_default_policy_registry("v1.0.0")
        ),
        audit_service=audit_service,
        unit_of_work=uow,
    )
    now = datetime(2026, 12, 4, 18, 30, 0, tzinfo=UTC)
    await conv_service.process_transition(
        ConversationTransitionRequest(
            conversation_id="conv-pg-fc-ok",
            agent_id="agent-pg-fc",
            triggering_event_id=uuid4(),
            target_state=ConversationState.CREATED,
            transition_reason_code="CREATED",
            occurred_at_utc=now,
            kind="create",
        )
    )
    await conv_service.process_transition(
        ConversationTransitionRequest(
            conversation_id="conv-pg-fc-ok",
            agent_id="agent-pg-fc",
            triggering_event_id=uuid4(),
            target_state=ConversationState.ACTIVE,
            transition_reason_code="TX_APPROVED",
            turn_indices=(0,),
            trusted_signals=TrustedStateSignals(
                signal_source=TrustedSignalSource.TRUSTED_PLATFORM_EVENT,
                caller_verified=True,
                disclosure_provided=True,
                explicit_confirmation=True,
            ),
            agent_action=AgentAction(
                action_id="q-ok",
                category=ActionCategory.INFORMATIONAL_QUERY,
            ),
            occurred_at_utc=now + timedelta(seconds=1),
            kind="advance",
        )
    )

    records = await audit_service.get_conversation_audit_trail("conv-pg-fc-ok")
    assert [r.event_type for r in records] == [
        AuditEventCategory.INGESTION_ACCEPTED,
        AuditEventCategory.CONVERSATION_STATE_CHANGED,
        AuditEventCategory.POLICY_EVALUATED,
        AuditEventCategory.ACTION_ALLOWED,
        AuditEventCategory.CONVERSATION_STATE_CHANGED,
    ]
    assert (await audit_service.verify_chain()).valid is True
