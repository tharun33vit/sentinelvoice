"""Unit tests proving strict outer AsyncSession ownership and UnitOfWork boundaries."""

import sys
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

import pytest

from sentinelvoice.audit import (
    GENESIS_HASH,
    AuditActorType,
    AuditEntryInput,
    AuditEventCategory,
    AuditTrailService,
)
from sentinelvoice.domain.errors import AuditConflictError, AuditSanitizationError
from sentinelvoice.domain.models import (
    ConversationTurn,
    EventType,
    NormalizedConversationEvent,
    SpeakerRole,
)
from sentinelvoice.invariant_engine.models import ConversationState
from sentinelvoice.persistence import (
    AuditRecordORM,
    ConversationORM,
    PostgresAuditRepository,
    PostgresConversationRepository,
    PostgresIngestionRepository,
    PostgresUnitOfWork,
)
from sentinelvoice.persistence.models import AuditChainHeadORM


class _SpyTx:
    """Tracks transaction commit vs rollback without touching a live database."""

    def __init__(self, session: "_SpyAsyncSession") -> None:
        self._session = session

    async def __aenter__(self) -> "_SpyTx":
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: Any,
    ) -> None:
        if exc_type is None:
            self._session.commit_count += 1
        else:
            self._session.rollback_count += 1


class _ScalarResult:
    def __init__(self, value: Any) -> None:
        self._value = value

    def first(self) -> Any:
        return self._value

    def scalar_one_or_none(self) -> Any:
        return self._value

    def scalar_one(self) -> Any:
        return self._value


class _SpyAsyncSession:
    """Minimal AsyncSession spy verifying lifecycle non-interference by repositories."""

    def __init__(self, *, scenario: str) -> None:
        self.scenario = scenario
        self.begin_count = 0
        self.commit_count = 0
        self.rollback_count = 0
        self.close_count = 0
        self.flush_count = 0
        self.executed_statements: list[Any] = []
        self.added_objects: list[Any] = []
        self._exec_idx = 0

    def begin(self) -> _SpyTx:
        self.begin_count += 1
        return _SpyTx(self)

    async def commit(self) -> None:  # pragma: no cover - must never be called by repo
        self.commit_count += 1
        raise AssertionError("Repository must never call commit() directly.")

    async def rollback(self) -> None:  # pragma: no cover - must never be called by repo
        self.rollback_count += 1
        raise AssertionError("Repository must never call rollback() directly.")

    async def close(self) -> None:  # pragma: no cover - must never be called by repo
        self.close_count += 1
        raise AssertionError("Repository must never call close() directly.")

    def add(self, obj: Any) -> None:
        self.added_objects.append(obj)

    async def flush(self) -> None:
        self.flush_count += 1

    async def refresh(self, obj: Any) -> None:
        now = datetime(2026, 12, 4, 17, 45, 0, tzinfo=UTC)
        if getattr(obj, "created_at", None) is None:
            obj.created_at = now
        if getattr(obj, "updated_at", None) is None and hasattr(obj, "updated_at"):
            obj.updated_at = now

    async def execute(self, stmt: Any) -> _ScalarResult:
        self.executed_statements.append(stmt)
        now = datetime(2026, 12, 4, 17, 45, 0, tzinfo=UTC)
        idx = self._exec_idx
        self._exec_idx += 1

        if self.scenario == "ingestion_plus_audit":
            # 0: pg_insert IngestionEventORM returning (id, status, received_at)
            # 1: pre-lock idempotency lookup -> None
            # 2: AuditChainHeadORM FOR UPDATE -> head row
            # 3: post-lock idempotency lookup -> None
            # 4: update AuditChainHeadORM -> None
            if idx == 0:
                row = type(
                    "Row",
                    (),
                    {
                        "id": UUID("11111111-1111-4111-8111-111111111111"),
                        "status": "pending",
                        "received_at": now,
                    },
                )()
                return _ScalarResult(row)
            if idx == 2:
                return _ScalarResult(
                    AuditChainHeadORM(
                        chain_id="global",
                        head_sequence=0,
                        head_hash=GENESIS_HASH,
                        updated_at=now,
                    )
                )
            return _ScalarResult(None)

        if self.scenario == "conversation_create_cas_audit":
            # create_conversation_atomic:
            # 0: _get_idempotent_replay -> None
            # 1: pg_insert ConversationORM returning ORM
            # apply_transition_cas:
            # 2: _get_idempotent_replay -> None
            # 3: existing ConversationORM -> agg
            # 4: update ConversationORM returning updated ORM
            # audit:
            # 5: pre-lock -> None, 6: head -> row, 7: post-lock -> None, 8: update head
            conv_created = ConversationORM(
                conversation_id="conv-spy-1",
                agent_id="agent-spy-1",
                current_state=ConversationState.CREATED.value,
                state_version=1,
                last_processed_turn_index=None,
                caller_verified=False,
                disclosure_provided=False,
                explicit_confirmation=False,
                escalation_requested=False,
                created_at=now,
                updated_at=now,
            )
            conv_active = ConversationORM(
                conversation_id="conv-spy-1",
                agent_id="agent-spy-1",
                current_state=ConversationState.ACTIVE.value,
                state_version=2,
                last_processed_turn_index=0,
                caller_verified=False,
                disclosure_provided=False,
                explicit_confirmation=False,
                escalation_requested=False,
                created_at=now,
                updated_at=now,
            )
            if idx == 1:
                return _ScalarResult(conv_created)
            if idx == 3:
                return _ScalarResult(conv_created)
            if idx == 4:
                return _ScalarResult(conv_active)
            if idx == 6:
                return _ScalarResult(
                    AuditChainHeadORM(
                        chain_id="global",
                        head_sequence=0,
                        head_hash=GENESIS_HASH,
                        updated_at=now,
                    )
                )
            return _ScalarResult(None)

        if self.scenario == "audit_conflict":
            # 0: pg_insert IngestionEventORM -> row
            # 1: Audit pre-lock lookup -> conflicting row!
            if idx == 0:
                row = type(
                    "Row",
                    (),
                    {
                        "id": UUID("11111111-1111-4111-8111-111111111111"),
                        "status": "pending",
                        "received_at": now,
                    },
                )()
                return _ScalarResult(row)
            if idx == 1:
                return _ScalarResult(
                    AuditRecordORM(
                        audit_id=uuid4(),
                        chain_sequence=1,
                        event_id=uuid4(),
                        conversation_id="conv-spy-1",
                        ingestion_event_id=None,
                        outbox_event_id=None,
                        event_type=AuditEventCategory.INGESTION_ACCEPTED.value,
                        actor_type=AuditActorType.EXTERNAL_SYSTEM.value,
                        actor_reference="gw-1",
                        action_category=None,
                        decision_outcome=None,
                        policy_version=None,
                        policy_set_digest=None,
                        reason_code="ACCEPTED",
                        structured_evidence={},
                        occurred_at=now,
                        recorded_at=now,
                        correlation_id="corr-1",
                        idempotency_key="audit-k",
                        canonical_payload_digest="f" * 64,
                        previous_hash=GENESIS_HASH,
                        record_hash="a" * 64,
                    )
                )
            return _ScalarResult(None)

        return _ScalarResult(None)


class _SpySessionFactory:
    """Callable async session factory counting outer vs standalone session allocations."""

    def __init__(self, *, scenario: str) -> None:
        self._scenario = scenario
        self.created_sessions: list[_SpyAsyncSession] = []

    @asynccontextmanager
    async def __call__(self) -> Any:
        sess = _SpyAsyncSession(scenario=self._scenario)
        self.created_sessions.append(sess)
        try:
            yield sess
        finally:
            sess.close_count += 1


def _sample_event() -> NormalizedConversationEvent:
    now = datetime(2026, 12, 4, 17, 45, 0, tzinfo=UTC)
    return NormalizedConversationEvent(
        event_id=UUID("11111111-1111-4111-8111-111111111111"),
        source_system="voice-gw",
        idempotency_key="idem-spy-1",
        conversation_id="conv-spy-1",
        agent_id="agent-spy-1",
        event_type=EventType.CONVERSATION_STARTED,
        occurred_at_utc=now,
        received_at_utc=now,
        payload_digest="a" * 64,
        turns=(
            ConversationTurn(
                turn_index=0,
                speaker=SpeakerRole.CALLER,
                text="Hello",
                original_text="Hello",
                timestamp_utc=now,
            ),
        ),
    )


@pytest.mark.unit
async def test_shared_uow_session_reused_without_nested_commit_or_close() -> None:
    """Outer PostgresUnitOfWork creates/commits/closes one session shared across repositories."""
    factory: Any = _SpySessionFactory(scenario="ingestion_plus_audit")
    uow = PostgresUnitOfWork(factory)
    ingestion_repo = PostgresIngestionRepository(factory)
    audit_repo = PostgresAuditRepository(factory)
    audit_service = AuditTrailService(repository=audit_repo)
    now = datetime(2026, 12, 4, 17, 45, 0, tzinfo=UTC)

    observed_sessions: list[Any] = []
    async with uow.transaction() as session:
        observed_sessions.append(session)
        receipt = await ingestion_repo.persist_event_and_outbox(
            event=_sample_event(),
            outbox_id=uuid4(),
            session=session,
        )
        # During the transaction, repositories must neither commit, roll back, nor close.
        assert session.begin_count == 1
        assert session.commit_count == 0
        assert session.rollback_count == 0
        assert session.close_count == 0
        assert session.flush_count == 1  # outbox row flushed cleanly for FK readiness

        await audit_service.record_event(
            AuditEntryInput(
                event_id=receipt.event_id,
                conversation_id=receipt.conversation_id,
                ingestion_event_id=receipt.event_id,
                outbox_event_id=receipt.outbox_event_id,
                event_type=AuditEventCategory.INGESTION_ACCEPTED,
                actor_type=AuditActorType.EXTERNAL_SYSTEM,
                actor_reference="voice-gw",
                reason_code="INGESTION_ACCEPTED",
                structured_evidence={"turn_count": 1},
                occurred_at=now,
                correlation_id="corr-spy-1",
                idempotency_key="audit-spy-1",
            ),
            session=session,
        )
        observed_sessions.append(session)
        assert session.commit_count == 0
        assert session.close_count == 0

    assert len(factory.created_sessions) == 1
    spy = factory.created_sessions[0]
    assert observed_sessions[0] is spy
    assert observed_sessions[1] is spy
    assert spy.begin_count == 1
    assert spy.commit_count == 1
    assert spy.rollback_count == 0
    assert spy.close_count == 1


@pytest.mark.unit
async def test_shared_uow_conversation_methods_never_manage_caller_session() -> None:
    """create_conversation_atomic and apply_transition_cas share one session cleanly."""
    factory: Any = _SpySessionFactory(scenario="conversation_create_cas_audit")
    uow = PostgresUnitOfWork(factory)
    conv_repo = PostgresConversationRepository(factory)
    audit_service = AuditTrailService(repository=PostgresAuditRepository(factory))
    now = datetime(2026, 12, 4, 17, 45, 0, tzinfo=UTC)

    async with uow.transaction() as session:
        await conv_repo.create_conversation_atomic(
            conversation_id="conv-spy-1",
            agent_id="agent-spy-1",
            triggering_event_id=uuid4(),
            occurred_at_utc=now,
            session=session,
        )
        await conv_repo.apply_transition_cas(
            conversation_id="conv-spy-1",
            expected_state_version=1,
            new_state=ConversationState.ACTIVE,
            last_processed_turn_index=0,
            caller_verified=False,
            disclosure_provided=False,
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
                conversation_id="conv-spy-1",
                event_type=AuditEventCategory.CONVERSATION_STATE_CHANGED,
                actor_type=AuditActorType.INVARIANT_ENGINE,
                actor_reference="agent-spy-1",
                reason_code="ACTIVATED",
                structured_evidence={"state_version": 2},
                occurred_at=now,
                correlation_id="conv-spy-1",
                idempotency_key="conv-state-spy",
            ),
            session=session,
        )
        assert session.commit_count == 0
        assert session.close_count == 0

    assert len(factory.created_sessions) == 1
    spy = factory.created_sessions[0]
    assert spy.begin_count == 1
    assert spy.commit_count == 1
    assert spy.rollback_count == 0
    assert spy.close_count == 1


@pytest.mark.unit
async def test_audit_failure_triggers_outer_uow_rollback() -> None:
    """Failures from audit append (sanitization or conflict) roll back the outer transaction."""
    factory: Any = _SpySessionFactory(scenario="audit_conflict")
    uow = PostgresUnitOfWork(factory)
    ingestion_repo = PostgresIngestionRepository(factory)
    audit_service = AuditTrailService(repository=PostgresAuditRepository(factory))
    now = datetime(2026, 12, 4, 17, 45, 0, tzinfo=UTC)

    with pytest.raises(AuditConflictError):
        async with uow.transaction() as session:
            await ingestion_repo.persist_event_and_outbox(
                event=_sample_event(),
                outbox_id=uuid4(),
                session=session,
            )
            await audit_service.record_event(
                AuditEntryInput(
                    event_id=uuid4(),
                    conversation_id="conv-spy-1",
                    event_type=AuditEventCategory.INGESTION_ACCEPTED,
                    actor_type=AuditActorType.EXTERNAL_SYSTEM,
                    actor_reference="gw-1",
                    reason_code="ACCEPTED",
                    structured_evidence={},
                    occurred_at=now,
                    correlation_id="corr-1",
                    idempotency_key="audit-k",
                ),
                session=session,
            )

    spy = factory.created_sessions[0]
    assert spy.commit_count == 0
    assert spy.rollback_count == 1
    assert spy.close_count == 1

    factory_san: Any = _SpySessionFactory(scenario="ingestion_plus_audit")
    uow_san = PostgresUnitOfWork(factory_san)
    with pytest.raises(AuditSanitizationError):
        async with uow_san.transaction() as session:
            await PostgresIngestionRepository(factory_san).persist_event_and_outbox(
                event=_sample_event(),
                outbox_id=uuid4(),
                session=session,
            )
            await AuditTrailService(repository=PostgresAuditRepository(factory_san)).record_event(
                AuditEntryInput(
                    event_id=uuid4(),
                    conversation_id="conv-spy-1",
                    event_type=AuditEventCategory.INGESTION_ACCEPTED,
                    actor_type=AuditActorType.EXTERNAL_SYSTEM,
                    actor_reference="gw-1",
                    reason_code="ACCEPTED",
                    structured_evidence={"bad": float("nan")},
                    occurred_at=now,
                    correlation_id="corr-1",
                    idempotency_key="audit-san",
                ),
                session=session,
            )

    spy_san = factory_san.created_sessions[0]
    assert spy_san.commit_count == 0
    assert spy_san.rollback_count == 1
    assert spy_san.close_count == 1


@pytest.mark.unit
async def test_standalone_repository_calls_keep_managing_own_sessions() -> None:
    """Without session argument, repositories continue owning their own session/TX."""
    factory: Any = _SpySessionFactory(scenario="ingestion_plus_audit")
    ingestion_repo = PostgresIngestionRepository(factory)

    receipt = await ingestion_repo.persist_event_and_outbox(
        event=_sample_event(),
        outbox_id=uuid4(),
    )
    assert not receipt.deduplicated
    assert len(factory.created_sessions) == 1
    spy = factory.created_sessions[0]
    assert spy.begin_count == 1
    assert spy.commit_count == 1
    assert spy.rollback_count == 0
    assert spy.close_count == 1


@pytest.mark.unit
def test_domain_models_remain_free_of_sqlalchemy_imports() -> None:
    """Ensure SQLAlchemy ORM/session types are not coupled into sentinelvoice.domain."""
    assert "sentinelvoice.domain.models" in sys.modules
    domain_model_file = sys.modules["sentinelvoice.domain.models"].__file__
    domain_error_file = sys.modules["sentinelvoice.domain.errors"].__file__
    assert domain_model_file is not None and domain_error_file is not None
    with open(domain_model_file, encoding="utf-8") as handle:
        assert "sqlalchemy" not in handle.read()
    with open(domain_error_file, encoding="utf-8") as handle:
        assert "sqlalchemy" not in handle.read()
