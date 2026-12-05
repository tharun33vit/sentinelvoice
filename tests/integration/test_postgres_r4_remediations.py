"""Real PostgreSQL regression tests for R4 Step 1B findings F-01 through F-06."""

from __future__ import annotations

import asyncio
import os
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
import pytest_asyncio
from alembic import command
from alembic.config import Config
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr
from sqlalchemy import delete, func, select, text, update
from sqlalchemy.ext.asyncio import AsyncEngine

from sentinelvoice.audit import (
    AuditActorType,
    AuditChainFailureReason,
    AuditEntryInput,
    AuditEventCategory,
    AuditTrailService,
)
from sentinelvoice.config.settings import Settings
from sentinelvoice.domain.errors import InvariantViolationError, StateVersionConflictError
from sentinelvoice.domain.models import Severity
from sentinelvoice.ingestion.interfaces import RawConversationPayload
from sentinelvoice.ingestion.service import EventIngestionService
from sentinelvoice.invariant_engine import (
    ConversationState,
    ConversationStateService,
    ConversationTransitionRequest,
    TrustedSignalSource,
    TrustedStateSignals,
)
from sentinelvoice.main import create_app
from sentinelvoice.normalization.normalizer import DeterministicEventNormalizer
from sentinelvoice.persistence.engine import build_async_engine, build_session_factory
from sentinelvoice.persistence.models import AuditChainHeadORM, AuditRecordORM, ConversationORM
from sentinelvoice.persistence.repositories import (
    PostgresAuditRepository,
    PostgresConversationRepository,
    PostgresIngestionRepository,
)
from sentinelvoice.persistence.uow import PostgresUnitOfWork
from sentinelvoice.policy_engine import (
    ActionCategory,
    AgentAction,
    ConditionOperator,
    DeterministicSafetyPolicyEvaluator,
    PolicyCondition,
    PolicyDecisionOutcome,
    PolicyDefinition,
    PolicyOrigin,
    PolicyRegistry,
    PolicyVersion,
    build_default_policies,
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
async def pg_r4_engine() -> AsyncIterator[AsyncEngine]:
    """Provision clean migrated PostgreSQL schema for each R4 remediation test."""
    db_url = _get_test_db_url()
    settings = Settings(_env_file=None, env="test", database_url=db_url, api_auth_enabled=False)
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


def _allowing_registry(version: str = "v1.0.0") -> PolicyRegistry:
    ver = PolicyVersion(value=version)
    allow_fin = PolicyDefinition(
        policy_id="POL-PG-ALLOW-FIN",
        name="Allow Confirmed Financial Action",
        description="Test policy allowing confirmed financial actions.",
        version=ver,
        origin=PolicyOrigin.ILLUSTRATIVE_DEMO,
        priority=10,
        severity=Severity.LOW,
        applicable_categories=(ActionCategory.FINANCIAL_TRANSACTION,),
        conditions=(
            PolicyCondition(field="context.caller_verified", operator=ConditionOperator.IS_TRUE),
            PolicyCondition(
                field="context.disclosure_provided", operator=ConditionOperator.IS_TRUE
            ),
            PolicyCondition(
                field="context.explicit_confirmation", operator=ConditionOperator.IS_TRUE
            ),
            PolicyCondition(
                field="context.escalation_requested", operator=ConditionOperator.IS_FALSE
            ),
        ),
        outcome=PolicyDecisionOutcome.ALLOW,
        rationale="Explicitly confirmed transaction.",
    )
    return PolicyRegistry(
        policy_set_version=ver,
        policies=(*build_default_policies(version=version), allow_fin),
    )


@pytest.mark.integration
@pytest.mark.postgres
async def test_pg_f01_f04_scoped_confirmation_concurrency_and_handoff_resume(
    pg_r4_engine: AsyncEngine,
) -> None:
    """PostgreSQL enforces single-use scoped confirmation, concurrency, and resume cleanup."""
    sf = build_session_factory(pg_r4_engine)
    conv_repo = PostgresConversationRepository(sf)
    audit_svc = AuditTrailService(repository=PostgresAuditRepository(sf))
    uow = PostgresUnitOfWork(sf)
    svc = ConversationStateService(
        repository=conv_repo,
        policy_evaluator=DeterministicSafetyPolicyEvaluator(_allowing_registry()),
        audit_service=audit_svc,
        unit_of_work=uow,
    )
    now = datetime(2026, 12, 4, 19, 20, 0, tzinfo=UTC)
    conv_id = f"conv-pg-f01-{uuid4().hex[:8]}"

    await svc.process_transition(
        ConversationTransitionRequest(
            conversation_id=conv_id,
            agent_id="agent-pg",
            triggering_event_id=uuid4(),
            target_state=ConversationState.CREATED,
            transition_reason_code="CREATED",
            occurred_at_utc=now,
            kind="create",
        )
    )

    # First confirmed financial transaction succeeds cleanly and stores explicit_confirmation=False
    first_tx = await svc.process_transition(
        ConversationTransitionRequest(
            conversation_id=conv_id,
            agent_id="agent-pg",
            triggering_event_id=uuid4(),
            target_state=ConversationState.ACTIVE,
            transition_reason_code="TX_1",
            turn_indices=(0,),
            trusted_signals=TrustedStateSignals(
                signal_source=TrustedSignalSource.TRUSTED_PLATFORM_EVENT,
                caller_verified=True,
                disclosure_provided=True,
                explicit_confirmation=True,
                confirmed_action_id="fin-1",
                confirmed_turn_index=0,
            ),
            agent_action=AgentAction(
                action_id="fin-1",
                category=ActionCategory.FINANCIAL_TRANSACTION,
                amount_cents=1500,
            ),
            occurred_at_utc=now + timedelta(seconds=1),
            kind="advance",
        )
    )
    assert first_tx.aggregate.explicit_confirmation is False

    # Second action without fresh confirmation fails
    with pytest.raises(InvariantViolationError) as exc_second:
        await svc.process_transition(
            ConversationTransitionRequest(
                conversation_id=conv_id,
                agent_id="agent-pg",
                triggering_event_id=uuid4(),
                target_state=ConversationState.ACTIVE,
                transition_reason_code="TX_2",
                turn_indices=(1,),
                agent_action=AgentAction(
                    action_id="fin-2",
                    category=ActionCategory.FINANCIAL_TRANSACTION,
                    amount_cents=2500,
                ),
                occurred_at_utc=now + timedelta(seconds=2),
                kind="advance",
            )
        )
    assert exc_second.value.error_code == "INV_C_EXPLICIT_CONFIRMATION"

    # Concurrent sensitive actions at same expected_state_version=2 cannot both succeed
    req_a = ConversationTransitionRequest(
        conversation_id=conv_id,
        agent_id="agent-pg",
        triggering_event_id=uuid4(),
        target_state=ConversationState.ACTIVE,
        transition_reason_code="CONC_TX_A",
        expected_state_version=2,
        turn_indices=(1,),
        trusted_signals=TrustedStateSignals(
            signal_source=TrustedSignalSource.TRUSTED_PLATFORM_EVENT,
            explicit_confirmation=True,
            confirmed_action_id="fin-conc-a",
        ),
        agent_action=AgentAction(
            action_id="fin-conc-a",
            category=ActionCategory.FINANCIAL_TRANSACTION,
            amount_cents=100,
        ),
        occurred_at_utc=now + timedelta(seconds=3),
        kind="advance",
    )
    req_b = ConversationTransitionRequest(
        conversation_id=conv_id,
        agent_id="agent-pg",
        triggering_event_id=uuid4(),
        target_state=ConversationState.ACTIVE,
        transition_reason_code="CONC_TX_B",
        expected_state_version=2,
        turn_indices=(1,),
        trusted_signals=TrustedStateSignals(
            signal_source=TrustedSignalSource.TRUSTED_PLATFORM_EVENT,
            explicit_confirmation=True,
            confirmed_action_id="fin-conc-b",
        ),
        agent_action=AgentAction(
            action_id="fin-conc-b",
            category=ActionCategory.FINANCIAL_TRANSACTION,
            amount_cents=100,
        ),
        occurred_at_utc=now + timedelta(seconds=3),
        kind="advance",
    )
    conc_results = await asyncio.gather(
        svc.process_transition(req_a),
        svc.process_transition(req_b),
        return_exceptions=True,
    )
    successes = [r for r in conc_results if not isinstance(r, BaseException)]
    conflicts = [r for r in conc_results if isinstance(r, StateVersionConflictError)]
    assert len(successes) == 1
    assert len(conflicts) == 1

    # F-04 PostgreSQL handoff -> authorized resume -> normal turn
    await svc.process_transition(
        ConversationTransitionRequest(
            conversation_id=conv_id,
            agent_id="agent-pg",
            triggering_event_id=uuid4(),
            target_state=ConversationState.ESCALATION_PENDING,
            transition_reason_code="ESCALATE",
            trusted_signals=TrustedStateSignals(
                signal_source=TrustedSignalSource.TRUSTED_PLATFORM_EVENT,
                escalation_requested=True,
            ),
            occurred_at_utc=now + timedelta(seconds=4),
            kind="advance",
        )
    )
    await svc.process_transition(
        ConversationTransitionRequest(
            conversation_id=conv_id,
            agent_id="agent-pg",
            triggering_event_id=uuid4(),
            target_state=ConversationState.HANDED_OFF,
            transition_reason_code="HANDOFF",
            occurred_at_utc=now + timedelta(seconds=5),
            kind="advance",
        )
    )
    resumed = await svc.process_transition(
        ConversationTransitionRequest(
            conversation_id=conv_id,
            agent_id="agent-pg",
            triggering_event_id=uuid4(),
            target_state=ConversationState.ACTIVE,
            transition_reason_code="OP_RESUME",
            trusted_signals=TrustedStateSignals(
                signal_source=TrustedSignalSource.AUTHORIZED_OPERATOR,
                authorized_by="op-pg",
                authorized_resume_from_handoff=True,
            ),
            occurred_at_utc=now + timedelta(seconds=6),
            kind="advance",
        )
    )
    assert resumed.aggregate.current_state == ConversationState.ACTIVE
    assert resumed.aggregate.escalation_requested is False

    post_resume = await svc.process_transition(
        ConversationTransitionRequest(
            conversation_id=conv_id,
            agent_id="agent-pg",
            triggering_event_id=uuid4(),
            target_state=ConversationState.ACTIVE,
            transition_reason_code="POST_RESUME_TURN",
            turn_indices=(2,),
            occurred_at_utc=now + timedelta(seconds=7),
            kind="advance",
        )
    )
    assert post_resume.aggregate.last_processed_turn_index == 2
    async with sf() as s:
        row = (
            await s.execute(
                select(ConversationORM).where(ConversationORM.conversation_id == conv_id)
            )
        ).scalar_one()
        assert row.explicit_confirmation is False
        assert row.escalation_requested is False


@pytest.mark.integration
@pytest.mark.postgres
async def test_pg_f02_audit_trailing_deletion_truncation_and_head_tamper(
    pg_r4_engine: AsyncEngine,
) -> None:
    """PostgreSQL verify_chain detects tail deletion, total truncation, and head mismatch."""
    sf = build_session_factory(pg_r4_engine)
    audit_svc = AuditTrailService(repository=PostgresAuditRepository(sf))
    now = datetime(2026, 12, 4, 19, 25, 0, tzinfo=UTC)

    for idx in range(1, 5):
        await audit_svc.record_event(
            AuditEntryInput(
                event_id=uuid4(),
                conversation_id="conv-pg-f02",
                event_type=AuditEventCategory.INGESTION_ACCEPTED,
                actor_type=AuditActorType.EXTERNAL_SYSTEM,
                actor_reference="pg-gw",
                reason_code=f"REC_{idx}",
                structured_evidence={"idx": idx},
                occurred_at=now + timedelta(seconds=idx),
                correlation_id="corr-pg-f02",
                idempotency_key=f"pg-f02-{idx}",
            )
        )

    assert (await audit_svc.verify_chain()).valid is True
    assert (await audit_svc.verify_chain(from_sequence=2, limit=2)).valid is True

    # Delete final record (seq=4)
    async with sf() as session:
        async with session.begin():
            await session.execute(delete(AuditRecordORM).where(AuditRecordORM.chain_sequence == 4))
    rep1 = await audit_svc.verify_chain()
    assert rep1.valid is False
    assert rep1.first_invalid is not None
    assert rep1.first_invalid.reason_code == AuditChainFailureReason.TRAILING_RECORDS_MISSING

    # Delete remaining trailing records (seq=2, 3)
    async with sf() as session:
        async with session.begin():
            await session.execute(
                delete(AuditRecordORM).where(AuditRecordORM.chain_sequence.in_([2, 3]))
            )
    rep2 = await audit_svc.verify_chain()
    assert rep2.valid is False
    assert rep2.first_invalid is not None
    assert rep2.first_invalid.reason_code == AuditChainFailureReason.TRAILING_RECORDS_MISSING

    # Delete all records (seq=1) while head_sequence == 4
    async with sf() as session:
        async with session.begin():
            await session.execute(delete(AuditRecordORM))
    rep_all = await audit_svc.verify_chain()
    assert rep_all.valid is False
    assert rep_all.first_invalid is not None
    assert rep_all.first_invalid.reason_code == AuditChainFailureReason.TRAILING_RECORDS_MISSING

    # Head hash tamper detection with fresh chain
    async with sf() as session:
        async with session.begin():
            await session.execute(
                update(AuditChainHeadORM)
                .where(AuditChainHeadORM.chain_id == "global")
                .values(head_sequence=0, head_hash="f" * 64)
            )
    rep_hash = await audit_svc.verify_chain()
    assert rep_hash.valid is False
    assert rep_hash.first_invalid is not None
    assert rep_hash.first_invalid.reason_code == AuditChainFailureReason.CHAIN_HEAD_MISMATCH


@pytest.mark.integration
@pytest.mark.postgres
async def test_pg_f03_max_length_key_and_colon_collision_safety(
    pg_r4_engine: AsyncEngine,
) -> None:
    """PostgreSQL ingestion + audit handles max-length keys and colon-ambiguous pairs."""
    sf = build_session_factory(pg_r4_engine)
    audit_svc = AuditTrailService(repository=PostgresAuditRepository(sf))
    ing_svc = EventIngestionService(
        normalizer=DeterministicEventNormalizer(),
        repository=PostgresIngestionRepository(sf),
        max_transcript_turns=50,
        audit_service=audit_svc,
        unit_of_work=PostgresUnitOfWork(sf),
    )

    def _raw(src: str, cid: str) -> RawConversationPayload:
        return RawConversationPayload.model_validate(
            {
                "source_system": src,
                "conversation_id": cid,
                "agent_id": "agent-f03",
                "event_type": "conversation.turn",
                "occurred_at": "2026-12-04T19:30:00Z",
                "turns": [
                    {
                        "turn_index": 0,
                        "speaker": "caller",
                        "text": "Boundary key check.",
                        "timestamp_utc": "2026-12-04T19:30:00Z",
                    }
                ],
            }
        )

    max_src = "x" * 128
    max_key = "y" * 256
    r1 = await ing_svc.ingest(idempotency_key=max_key, payload=_raw(max_src, "conv-pg-max"))
    r2 = await ing_svc.ingest(idempotency_key=max_key, payload=_raw(max_src, "conv-pg-max"))
    assert not r1.deduplicated
    assert r2.deduplicated

    c1 = await ing_svc.ingest(idempotency_key="c", payload=_raw("a:b", "conv-pg-col1"))
    c2 = await ing_svc.ingest(idempotency_key="b:c", payload=_raw("a", "conv-pg-col2"))
    assert not c1.deduplicated
    assert not c2.deduplicated

    async with sf() as session:
        audit_cnt = (
            await session.execute(select(func.count()).select_from(AuditRecordORM))
        ).scalar_one()
        assert audit_cnt == 3
    assert (await audit_svc.verify_chain()).valid is True


@pytest.mark.integration
@pytest.mark.postgres
async def test_pg_f05_f06_authenticated_runtime_and_fatal_worker_readiness(
    pg_r4_engine: AsyncEngine,
) -> None:
    """Real PostgreSQL runtime enforces Bearer auth on /v1/events and reports failed worker 503."""
    _ = pg_r4_engine
    db_url = _get_test_db_url()
    token = "pg-r4-runtime-bearer-token-987654"
    settings = Settings(
        _env_file=None,
        env="test",
        log_level="WARNING",
        database_url=db_url,
        outbox_worker_enabled=True,
        outbox_poll_interval_seconds=0.05,
        outbox_shutdown_timeout_seconds=3.0,
        api_bearer_token=SecretStr(token),
    )
    app = create_app(settings=settings)
    now_iso = datetime.now(UTC).isoformat()
    payload: dict[str, Any] = {
        "source_system": "pg-f05-f06",
        "conversation_id": f"conv-pg-f06-{uuid4().hex[:8]}",
        "agent_id": "agent-pg",
        "event_type": "conversation.turn",
        "occurred_at": now_iso,
        "turns": [{"turn_index": 0, "speaker": "caller", "text": "Hi.", "timestamp_utc": now_iso}],
    }

    async with app.router.lifespan_context(app):
        worker = app.state.outbox_worker
        runtime_engine = app.state.db_engine
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            assert (await client.get("/healthz")).status_code == 200
            r_ok = await client.get("/readyz")
            assert r_ok.status_code == 200
            assert r_ok.json()["worker_status"] == "running"

            unauth = await client.post(
                "/v1/events",
                json=payload,
                headers={"X-Idempotency-Key": "pg-auth-1"},
            )
            assert unauth.status_code == 401

            bad_auth = await client.post(
                "/v1/events",
                json=payload,
                headers={"Authorization": "Bearer invalid", "X-Idempotency-Key": "pg-auth-2"},
            )
            assert bad_auth.status_code == 401

            # Inject fatal dispatcher crash into real OutboxWorker
            async def _boom(**_kwargs: Any) -> Any:
                raise RuntimeError("pg-f06-fatal-dispatcher")

            worker._outbox_repo.claim_batch = _boom  # type: ignore[method-assign]
            for _ in range(50):
                if worker.fatal_error is not None:
                    break
                await asyncio.sleep(0.02)

            assert worker.fatal_error == "RuntimeError"
            r_fail = await client.get("/readyz")
            assert r_fail.status_code == 503
            assert r_fail.json()["ready"] is False
            assert r_fail.json()["worker_status"] == "failed"

    assert runtime_engine.pool.checkedout() == 0
