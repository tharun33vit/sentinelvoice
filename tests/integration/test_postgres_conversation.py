"""Real PostgreSQL integration tests for conversation state, invariants, and audit trail."""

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
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine

from sentinelvoice.config.settings import Settings
from sentinelvoice.domain.errors import (
    InvalidConversationTransitionError,
    InvariantViolationError,
    StateVersionConflictError,
    TurnOrderingError,
)
from sentinelvoice.invariant_engine import (
    ConversationState,
    ConversationStateService,
    ConversationTransitionRequest,
    TrustedSignalSource,
    TrustedStateSignals,
)
from sentinelvoice.persistence.engine import build_async_engine, build_session_factory
from sentinelvoice.persistence.models import ConversationORM, ConversationStateTransitionORM
from sentinelvoice.persistence.repositories import PostgresConversationRepository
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
            "PostgreSQL conversation tests skipped: SENTINELVOICE_TEST_DATABASE_URL is not set."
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
async def pg_conv_engine() -> AsyncIterator[AsyncEngine]:
    """Provision clean PostgreSQL schema through migration 0004."""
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
async def test_migration_0004_upgrade_and_downgrade(pg_conv_engine: AsyncEngine) -> None:
    """Verify migration 0004 creates and cleanly drops conversation tables."""
    db_url = _get_test_db_url()
    async with pg_conv_engine.connect() as conn:
        tables = (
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
        assert "conversations" in tables
        assert "conversation_state_transitions" in tables

    await pg_conv_engine.dispose()
    await asyncio.to_thread(_run_alembic, db_url, "downgrade", "0003_outbox_reclaim_receipts")
    async with pg_conv_engine.connect() as conn:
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
        assert "conversations" not in tables_after
        assert "conversation_state_transitions" not in tables_after

    await pg_conv_engine.dispose()
    await asyncio.to_thread(_run_alembic, db_url, "upgrade", "head")


@pytest.mark.integration
@pytest.mark.postgres
async def test_conversation_lifecycle_audit_history_and_idempotency(
    pg_conv_engine: AsyncEngine,
) -> None:
    """Verify full lifecycle transitions, atomic audit trail, and idempotent event replay."""
    from sentinelvoice.audit import AuditTrailService
    from sentinelvoice.persistence import PostgresAuditRepository, PostgresUnitOfWork

    session_factory = build_session_factory(pg_conv_engine)
    repo = PostgresConversationRepository(session_factory)
    evaluator = DeterministicSafetyPolicyEvaluator(build_default_policy_registry("v1.0.0"))
    service = ConversationStateService(
        repository=repo,
        policy_evaluator=evaluator,
        audit_service=AuditTrailService(repository=PostgresAuditRepository(session_factory)),
        unit_of_work=PostgresUnitOfWork(session_factory),
    )
    now = datetime(2026, 12, 4, 12, 0, 0, tzinfo=UTC)

    create_id = uuid4()
    created = await service.process_transition(
        ConversationTransitionRequest(
            conversation_id="conv-pg-life-1",
            agent_id="agent-pg-1",
            triggering_event_id=create_id,
            target_state=ConversationState.CREATED,
            transition_reason_code="CONVERSATION_CREATED",
            occurred_at_utc=now,
            kind="create",
        )
    )
    assert created.aggregate.current_state == ConversationState.CREATED
    assert created.aggregate.state_version == 1
    assert created.deduplicated is False

    # Turn 0 + trusted disclosure/verification -> ACTIVE (state_version=2)
    turn0_id = uuid4()
    active_out = await service.process_transition(
        ConversationTransitionRequest(
            conversation_id="conv-pg-life-1",
            agent_id="agent-pg-1",
            triggering_event_id=turn0_id,
            target_state=ConversationState.ACTIVE,
            transition_reason_code="DISCLOSURE_AND_VERIFICATION",
            turn_indices=(0,),
            trusted_signals=TrustedStateSignals(
                signal_source=TrustedSignalSource.TRUSTED_PLATFORM_EVENT,
                caller_verified=True,
                disclosure_provided=True,
            ),
            agent_action=AgentAction(
                action_id="q-balance",
                category=ActionCategory.INFORMATIONAL_QUERY,
            ),
            occurred_at_utc=now + timedelta(seconds=1),
            kind="advance",
        )
    )
    assert active_out.aggregate.current_state == ConversationState.ACTIVE
    assert active_out.aggregate.state_version == 2
    assert active_out.aggregate.last_processed_turn_index == 0

    # Escalation -> ESCALATION_PENDING (v3) -> HANDED_OFF (v4) -> COMPLETED (v5)
    await service.process_transition(
        ConversationTransitionRequest(
            conversation_id="conv-pg-life-1",
            agent_id="agent-pg-1",
            triggering_event_id=uuid4(),
            target_state=ConversationState.ESCALATION_PENDING,
            transition_reason_code="CALLER_REQUESTED_AGENT",
            turn_indices=(1,),
            trusted_signals=TrustedStateSignals(
                signal_source=TrustedSignalSource.TRUSTED_PLATFORM_EVENT,
                escalation_requested=True,
            ),
            occurred_at_utc=now + timedelta(seconds=2),
            kind="advance",
        )
    )
    await service.process_transition(
        ConversationTransitionRequest(
            conversation_id="conv-pg-life-1",
            agent_id="agent-pg-1",
            triggering_event_id=uuid4(),
            target_state=ConversationState.HANDED_OFF,
            transition_reason_code="HUMAN_AGENT_CONNECTED",
            occurred_at_utc=now + timedelta(seconds=3),
            kind="advance",
        )
    )
    await service.process_transition(
        ConversationTransitionRequest(
            conversation_id="conv-pg-life-1",
            agent_id="agent-pg-1",
            triggering_event_id=uuid4(),
            target_state=ConversationState.COMPLETED,
            transition_reason_code="HANDOFF_RESOLVED",
            occurred_at_utc=now + timedelta(seconds=4),
            kind="advance",
        )
    )

    # Idempotent replay of turn0_id AFTER conversation already reached COMPLETED (v5)!
    replay = await service.process_transition(
        ConversationTransitionRequest(
            conversation_id="conv-pg-life-1",
            agent_id="agent-pg-1",
            triggering_event_id=turn0_id,
            target_state=ConversationState.ACTIVE,
            transition_reason_code="DISCLOSURE_AND_VERIFICATION",
            turn_indices=(0,),
            occurred_at_utc=now + timedelta(seconds=1),
            kind="advance",
        )
    )
    assert replay.deduplicated is True
    assert replay.audit_record.state_version == 2
    assert replay.aggregate.current_state == ConversationState.COMPLETED
    assert replay.aggregate.state_version == 5

    history = await service.get_history("conv-pg-life-1")
    assert [h.state_version for h in history] == [1, 2, 3, 4, 5]
    assert [h.new_state for h in history] == [
        ConversationState.CREATED,
        ConversationState.ACTIVE,
        ConversationState.ESCALATION_PENDING,
        ConversationState.HANDED_OFF,
        ConversationState.COMPLETED,
    ]
    assert history[0].previous_state is None
    assert history[1].previous_state == ConversationState.CREATED


@pytest.mark.integration
@pytest.mark.postgres
async def test_postgres_rollback_out_of_order_and_unique_constraints(
    pg_conv_engine: AsyncEngine,
) -> None:
    """Failed transitions roll back atomically and PostgreSQL constraints reject corruption."""
    from sentinelvoice.audit import AuditTrailService
    from sentinelvoice.persistence import PostgresAuditRepository, PostgresUnitOfWork

    session_factory = build_session_factory(pg_conv_engine)
    repo = PostgresConversationRepository(session_factory)
    service = ConversationStateService(
        repository=repo,
        policy_evaluator=DeterministicSafetyPolicyEvaluator(
            build_default_policy_registry("v1.0.0")
        ),
        audit_service=AuditTrailService(repository=PostgresAuditRepository(session_factory)),
        unit_of_work=PostgresUnitOfWork(session_factory),
    )
    now = datetime(2026, 12, 4, 12, 0, 0, tzinfo=UTC)

    await service.process_transition(
        ConversationTransitionRequest(
            conversation_id="conv-pg-err-1",
            agent_id="agent-1",
            triggering_event_id=uuid4(),
            target_state=ConversationState.CREATED,
            transition_reason_code="CONVERSATION_CREATED",
            occurred_at_utc=now,
            kind="create",
        )
    )
    await service.process_transition(
        ConversationTransitionRequest(
            conversation_id="conv-pg-err-1",
            agent_id="agent-1",
            triggering_event_id=uuid4(),
            target_state=ConversationState.ACTIVE,
            transition_reason_code="TURN_0",
            turn_indices=(0,),
            occurred_at_utc=now,
            kind="advance",
        )
    )

    # Out-of-order turn index 2 (skipping 1) must reject without advancing version
    with pytest.raises(TurnOrderingError):
        await service.process_transition(
            ConversationTransitionRequest(
                conversation_id="conv-pg-err-1",
                agent_id="agent-1",
                triggering_event_id=uuid4(),
                target_state=ConversationState.ACTIVE,
                transition_reason_code="OUT_OF_ORDER",
                turn_indices=(2,),
                occurred_at_utc=now,
                kind="advance",
            )
        )

    # Unverified sensitive action fails invariant and leaves state_version == 2
    with pytest.raises(InvariantViolationError):
        await service.process_transition(
            ConversationTransitionRequest(
                conversation_id="conv-pg-err-1",
                agent_id="agent-1",
                triggering_event_id=uuid4(),
                target_state=ConversationState.ACTIVE,
                transition_reason_code="BAD_ACTION",
                turn_indices=(1,),
                agent_action=AgentAction(
                    action_id="tx-unverified",
                    category=ActionCategory.FINANCIAL_TRANSACTION,
                    amount_cents=500,
                ),
                occurred_at_utc=now,
                kind="advance",
            )
        )

    # Invalid direct state transition CREATED->HANDED_OFF equivalent (ACTIVE->HANDED_OFF)
    with pytest.raises(InvalidConversationTransitionError):
        await service.process_transition(
            ConversationTransitionRequest(
                conversation_id="conv-pg-err-1",
                agent_id="agent-1",
                triggering_event_id=uuid4(),
                target_state=ConversationState.HANDED_OFF,
                transition_reason_code="SKIP_ESCALATION",
                occurred_at_utc=now,
                kind="advance",
            )
        )

    agg = await service.get_conversation("conv-pg-err-1")
    assert agg is not None
    assert agg.state_version == 2
    assert agg.last_processed_turn_index == 0

    # Verify PostgreSQL CHECK and UNIQUE constraints directly
    with pytest.raises(IntegrityError):
        async with session_factory() as session:
            async with session.begin():
                session.add(
                    ConversationORM(
                        conversation_id="conv-bad-state",
                        agent_id="agent-1",
                        current_state="bogus_state",
                        state_version=1,
                    )
                )

    with pytest.raises(IntegrityError):
        async with session_factory() as session:
            async with session.begin():
                session.add(
                    ConversationStateTransitionORM(
                        id=uuid4(),
                        conversation_id="conv-pg-err-1",
                        previous_state="created",
                        new_state="active",
                        transition_reason_code="DUP_VERSION",
                        triggering_event_id=uuid4(),
                        state_version=2,  # duplicates existing (conv-pg-err-1, 2)
                        occurred_at=now,
                    )
                )

    # Simulate failed atomic transaction mid-way (after CAS update, transition insert fails)
    with pytest.raises(IntegrityError):
        async with session_factory() as session:
            async with session.begin():
                await session.execute(
                    text(
                        "UPDATE conversations SET state_version = 3 "
                        "WHERE conversation_id = 'conv-pg-err-1'"
                    )
                )
                session.add(
                    ConversationStateTransitionORM(
                        id=uuid4(),
                        conversation_id="conv-pg-err-1",
                        previous_state="active",
                        new_state="active",
                        transition_reason_code="ROLLBACK_TEST",
                        triggering_event_id=uuid4(),
                        state_version=2,  # violates unique (conversation_id, state_version)
                        occurred_at=now,
                    )
                )

    agg_after_rb = await service.get_conversation("conv-pg-err-1")
    assert agg_after_rb is not None
    assert agg_after_rb.state_version == 2  # rolled back cleanly!
    async with session_factory() as session:
        tx_count = (
            await session.execute(
                select(func.count())
                .select_from(ConversationStateTransitionORM)
                .where(ConversationStateTransitionORM.conversation_id == "conv-pg-err-1")
            )
        ).scalar_one()
        assert tx_count == 2
        _ = StateVersionConflictError
