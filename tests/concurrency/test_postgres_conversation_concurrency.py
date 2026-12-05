"""Real PostgreSQL concurrency tests for conversation optimistic CAS & idempotency."""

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
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from sentinelvoice.config.settings import Settings
from sentinelvoice.domain.errors import StateVersionConflictError
from sentinelvoice.invariant_engine import (
    ConversationState,
    ConversationStateService,
    ConversationTransitionOutcome,
    ConversationTransitionRequest,
)
from sentinelvoice.persistence.engine import build_async_engine, build_session_factory
from sentinelvoice.persistence.repositories import PostgresConversationRepository
from sentinelvoice.policy_engine import (
    DeterministicSafetyPolicyEvaluator,
    build_default_policy_registry,
)

_REPO_ROOT = Path(__file__).resolve().parents[2]


def _get_test_db_url() -> str:
    url = os.environ.get("SENTINELVOICE_TEST_DATABASE_URL", "").strip()
    if not url:
        pytest.skip(
            "PostgreSQL conversation concurrency tests skipped: "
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
async def pg_conv_concurrency_engine() -> AsyncIterator[AsyncEngine]:
    """Provision clean PostgreSQL schema through migration 0004 for concurrency tests."""
    db_url = _get_test_db_url()
    settings = Settings(
        _env_file=None,
        env="test",
        database_url=db_url,
        db_pool_size=25,
        db_max_overflow=30,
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
async def test_concurrent_conflicting_transitions_allow_exactly_one_cas_winner(
    pg_conv_concurrency_engine: AsyncEngine,
) -> None:
    """15 concurrent workers racing at expected_state_version=1 yield 1 winner, 14 conflicts."""
    from sentinelvoice.audit import AuditTrailService
    from sentinelvoice.persistence import PostgresAuditRepository, PostgresUnitOfWork

    session_factory = build_session_factory(pg_conv_concurrency_engine)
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
            conversation_id="conv-cas-race",
            agent_id="agent-cas",
            triggering_event_id=uuid4(),
            target_state=ConversationState.CREATED,
            transition_reason_code="CREATED",
            occurred_at_utc=now,
            kind="create",
        )
    )

    async def _race(idx: int) -> ConversationTransitionOutcome:
        return await service.process_transition(
            ConversationTransitionRequest(
                conversation_id="conv-cas-race",
                agent_id="agent-cas",
                triggering_event_id=uuid4(),
                target_state=ConversationState.ACTIVE,
                transition_reason_code=f"RACE_WORKER_{idx}",
                expected_state_version=1,
                turn_indices=(0,),
                occurred_at_utc=now,
                kind="advance",
            )
        )

    results = await asyncio.gather(*[_race(i) for i in range(15)], return_exceptions=True)

    winners = [r for r in results if isinstance(r, ConversationTransitionOutcome)]
    conflicts = [r for r in results if isinstance(r, StateVersionConflictError)]
    assert len(winners) == 1
    assert len(conflicts) == 14
    assert winners[0].aggregate.state_version == 2
    assert winners[0].aggregate.last_processed_turn_index == 0

    history = await service.get_history("conv-cas-race")
    assert [h.state_version for h in history] == [1, 2]


@pytest.mark.concurrency
@pytest.mark.postgres
async def test_concurrent_duplicate_event_delivery_produces_one_transition(
    pg_conv_concurrency_engine: AsyncEngine,
) -> None:
    """15 concurrent redeliveries of the same triggering_event_id advance state once."""
    from sentinelvoice.audit import AuditTrailService
    from sentinelvoice.persistence import PostgresAuditRepository, PostgresUnitOfWork

    session_factory = build_session_factory(pg_conv_concurrency_engine)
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
            conversation_id="conv-dup-race",
            agent_id="agent-dup",
            triggering_event_id=uuid4(),
            target_state=ConversationState.CREATED,
            transition_reason_code="CREATED",
            occurred_at_utc=now,
            kind="create",
        )
    )

    shared_event_id = uuid4()

    async def _deliver() -> ConversationTransitionOutcome:
        return await service.process_transition(
            ConversationTransitionRequest(
                conversation_id="conv-dup-race",
                agent_id="agent-dup",
                triggering_event_id=shared_event_id,
                target_state=ConversationState.ACTIVE,
                transition_reason_code="TURN_ZERO",
                expected_state_version=1,
                turn_indices=(0,),
                occurred_at_utc=now,
                kind="advance",
            )
        )

    outcomes = await asyncio.gather(*[_deliver() for _ in range(15)])
    assert all(out.audit_record.triggering_event_id == shared_event_id for out in outcomes)
    assert sum(1 for out in outcomes if not out.deduplicated) == 1
    assert sum(1 for out in outcomes if out.deduplicated) == 14

    agg = await service.get_conversation("conv-dup-race")
    assert agg is not None
    assert agg.state_version == 2
    assert agg.last_processed_turn_index == 0

    history = await service.get_history("conv-dup-race")
    assert len(history) == 2
