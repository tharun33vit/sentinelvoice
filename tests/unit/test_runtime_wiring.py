"""Unit and lifecycle tests for SentinelVoice production runtime composition (Stage R3)."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from sentinelvoice.audit.service import AuditTrailService
from sentinelvoice.config.settings import Settings
from sentinelvoice.domain.errors import AuditConflictError, AuditPersistenceError
from sentinelvoice.domain.models import EventStatus, EventType
from sentinelvoice.ingestion.interfaces import IngestionReceipt
from sentinelvoice.main import app as module_app
from sentinelvoice.main import create_app
from sentinelvoice.persistence.interfaces import OutboxClaimBatch
from sentinelvoice.persistence.uow import PostgresUnitOfWork
from sentinelvoice.policy_engine.registry import PolicyRegistry
from sentinelvoice.runtime import (
    build_and_start_runtime_container,
    build_runtime_container,
    compose_runtime_container,
    shutdown_runtime_container,
    start_runtime_worker,
)


def _make_fake_engine() -> MagicMock:
    engine = MagicMock(spec=AsyncEngine)
    engine.dispose = AsyncMock(return_value=None)
    return engine


def _make_fake_session_factory() -> MagicMock:
    return MagicMock(spec=async_sessionmaker[AsyncSession])


def test_build_runtime_container_uses_single_engine_and_shared_uow_and_audit(
    test_settings: Settings,
) -> None:
    """Runtime composition builds one engine, one session factory, UoW, and AuditTrailService."""
    engine = _make_fake_engine()
    session_factory = _make_fake_session_factory()
    engine_calls = 0
    sf_calls = 0

    def fake_engine_builder(settings: Settings) -> AsyncEngine:
        nonlocal engine_calls
        engine_calls += 1
        assert settings is test_settings
        return engine

    def fake_sf_builder(eng: AsyncEngine) -> async_sessionmaker[AsyncSession]:
        nonlocal sf_calls
        sf_calls += 1
        assert eng is engine
        return session_factory

    container = build_runtime_container(
        test_settings,
        engine_builder=fake_engine_builder,
        session_factory_builder=fake_sf_builder,
    )

    assert engine_calls == 1
    assert sf_calls == 1
    assert container.db_engine is engine
    assert container.session_factory is session_factory
    assert isinstance(container.unit_of_work, PostgresUnitOfWork)
    assert isinstance(container.audit_service, AuditTrailService)
    assert container.ingestion_service._audit_service is container.audit_service
    assert container.ingestion_service._uow is container.unit_of_work
    assert container.conversation_service._audit_service is container.audit_service
    assert container.conversation_service._uow is container.unit_of_work
    assert container.outbox_handler._receipt_repository is container.receipt_repository
    assert container.outbox_handler._uow is container.unit_of_work
    assert container.outbox_worker._audit_service is container.audit_service
    assert len(container.policy_registry.policies) > 0


def test_create_app_does_not_start_worker_or_engine_at_import_time(
    test_settings: Settings,
) -> None:
    """Creating FastAPI app (and importing main.app) must not open pools or spawn tasks."""
    created = create_app(settings=test_settings)

    for candidate in (module_app, created):
        assert candidate.state.runtime_container is None
        assert candidate.state.db_engine is None
        assert candidate.state.outbox_worker is None
        assert candidate.state.ingestion_repository is None
        assert candidate.state.ingestion_service is None


async def test_startup_fails_closed_for_invalid_config_or_empty_policy_registry(
    test_settings: Settings,
) -> None:
    """Startup rejects missing database URL or empty policy registry before yielding."""
    bad_settings = test_settings.model_copy(update={"database_url": "   "})
    invalid_app = create_app(settings=bad_settings)
    with pytest.raises(AuditPersistenceError) as exc_info:
        async with invalid_app.router.lifespan_context(invalid_app):
            pass
    assert exc_info.value.error_code == "RUNTIME_CONFIGURATION_ERROR"

    empty_registry = PolicyRegistry(
        policy_set_version=test_settings.active_policy_version,
        policies=(),
    )
    with pytest.raises(AuditPersistenceError) as empty_exc:
        await build_and_start_runtime_container(
            test_settings,
            engine_builder=lambda _s: _make_fake_engine(),
            session_factory_builder=lambda _e: _make_fake_session_factory(),
            policy_registry_builder=lambda _v: empty_registry,
        )
    assert empty_exc.value.error_code == "RUNTIME_CONFIGURATION_ERROR"


async def test_partial_startup_failure_disposes_engine_and_cleans_up_worker(
    test_settings: Settings,
) -> None:
    """Failures mid-startup must dispose DB engine and never leak running worker tasks."""
    fake_engine = _make_fake_engine()

    # Case A: Composition fails after engine allocation
    def failing_session_factory(_eng: AsyncEngine) -> async_sessionmaker[AsyncSession]:
        raise RuntimeError("session factory boom")

    with pytest.raises(RuntimeError, match="session factory boom"):
        await build_and_start_runtime_container(
            test_settings,
            engine_builder=lambda _s: fake_engine,
            session_factory_builder=failing_session_factory,
        )
    fake_engine.dispose.assert_awaited_once()

    # Case B: OutboxWorker.start raises after container was composed
    fake_engine_b = _make_fake_engine()
    container = compose_runtime_container(
        settings=test_settings,
        db_engine=fake_engine_b,
        session_factory_builder=lambda _e: _make_fake_session_factory(),
    )
    container.outbox_worker.start = AsyncMock(side_effect=RuntimeError("worker start boom"))  # type: ignore[method-assign]
    container.outbox_worker.stop = AsyncMock(return_value=None)  # type: ignore[method-assign]

    broken_app = create_app(
        settings=test_settings,
        runtime_builder=lambda _s: container,
    )
    with pytest.raises(RuntimeError, match="worker start boom"):
        async with broken_app.router.lifespan_context(broken_app):
            pass

    fake_engine_b.dispose.assert_awaited_once()
    assert broken_app.state.runtime_container is None


async def test_lifespan_starts_and_stops_worker_and_disposes_engine(
    test_settings: Settings,
) -> None:
    """Lifespan starts OutboxWorker when enabled, stops it gracefully, and disposes engine."""
    fake_engine = _make_fake_engine()
    container = compose_runtime_container(
        settings=test_settings,
        db_engine=fake_engine,
        session_factory_builder=lambda _e: _make_fake_session_factory(),
    )
    container.outbox_worker._outbox_repo.claim_batch = AsyncMock(  # type: ignore[method-assign]
        return_value=OutboxClaimBatch(records=(), reclaimed_count=0, dead_lettered_count=0)
    )

    app = create_app(
        settings=test_settings,
        runtime_builder=lambda _s: container,
    )

    assert container.outbox_worker.is_running is False
    async with app.router.lifespan_context(app):
        assert app.state.runtime_container is container
        assert app.state.db_engine is fake_engine
        assert app.state.ingestion_service is container.ingestion_service
        assert app.state.conversation_service is container.conversation_service
        assert app.state.audit_service is container.audit_service
        assert app.state.outbox_worker is container.outbox_worker
        assert container.outbox_worker.is_running is True
        await asyncio.sleep(0)

    assert container.outbox_worker.is_running is False
    fake_engine.dispose.assert_awaited_once()
    assert app.state.runtime_container is None
    assert app.state.outbox_worker is None


async def test_duplicate_worker_start_is_prevented(test_settings: Settings) -> None:
    """Calling start_runtime_worker or worker.start twice never spawns a second loop."""
    fake_engine = _make_fake_engine()
    container = compose_runtime_container(
        settings=test_settings,
        db_engine=fake_engine,
        session_factory_builder=lambda _e: _make_fake_session_factory(),
    )
    container.outbox_worker._outbox_repo.claim_batch = AsyncMock(  # type: ignore[method-assign]
        return_value=OutboxClaimBatch(records=(), reclaimed_count=0, dead_lettered_count=0)
    )

    try:
        first_started = await start_runtime_worker(container)
        first_task = container.outbox_worker._dispatcher_task
        second_started = await start_runtime_worker(container)
        await container.outbox_worker.start()

        assert first_started is True
        assert second_started is False
        assert container.outbox_worker._dispatcher_task is first_task
    finally:
        await shutdown_runtime_container(container)


async def test_post_events_uses_composed_service_and_fails_cleanly_before_lifespan(
    test_settings: Settings,
) -> None:
    """POST /v1/events delegates to runtime service and refuses calls before lifespan boots."""
    # Uninitialized app (lifespan not entered) must fail cleanly without AttributeError
    unbooted_app = create_app(settings=test_settings)
    transport_unbooted = ASGITransport(app=unbooted_app)
    now_iso = datetime.now(UTC).isoformat()
    payload_body: dict[str, Any] = {
        "source_system": "unit-test",
        "conversation_id": "conv-unbooted-1",
        "agent_id": "agent-1",
        "event_type": "conversation.started",
        "occurred_at": now_iso,
        "turns": [
            {
                "turn_index": 0,
                "speaker": "caller",
                "text": "Hello, I want to check my balance.",
                "timestamp_utc": now_iso,
            }
        ],
        "metadata": {},
    }
    auth_headers = {"Authorization": "Bearer test-ingress-bearer-token-123456"}
    async with AsyncClient(transport=transport_unbooted, base_url="http://testserver") as client:
        unbooted_resp = await client.post(
            "/v1/events",
            json=payload_body,
            headers={**auth_headers, "X-Idempotency-Key": "unbooted-key-1"},
        )
        assert unbooted_resp.status_code == 500
        assert unbooted_resp.json()["error_code"] == "RUNTIME_NOT_INITIALIZED"

    # Booted runtime app with worker disabled dispatches through composed ingestion_service
    disabled_worker_settings = test_settings.model_copy(update={"outbox_worker_enabled": False})
    fake_engine = _make_fake_engine()
    container = compose_runtime_container(
        settings=disabled_worker_settings,
        db_engine=fake_engine,
        session_factory_builder=lambda _e: _make_fake_session_factory(),
    )
    receipt = IngestionReceipt(
        event_id=uuid4(),
        outbox_event_id=uuid4(),
        conversation_id="conv-runtime-1",
        event_type=EventType.CONVERSATION_STARTED,
        payload_digest="a" * 64,
        status=EventStatus.PENDING,
        received_at=datetime.now(UTC),
        deduplicated=False,
    )
    ingest_mock = AsyncMock(return_value=receipt)
    container.ingestion_service.ingest = ingest_mock  # type: ignore[method-assign]

    app = create_app(
        settings=disabled_worker_settings,
        runtime_builder=lambda _s: container,
    )
    async with app.router.lifespan_context(app):
        assert container.outbox_worker.is_running is False
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            resp = await client.post(
                "/v1/events",
                json={**payload_body, "conversation_id": "conv-runtime-1"},
                headers={**auth_headers, "X-Idempotency-Key": "runtime-key-1"},
            )
            assert resp.status_code == 202
            assert resp.json()["conversation_id"] == "conv-runtime-1"
            ingest_mock.assert_awaited_once()

            # Ensure AuditConflictError stays HTTP 500 (never 409)
            container.ingestion_service.ingest = AsyncMock(  # type: ignore[method-assign]
                side_effect=AuditConflictError("tamper conflict")
            )
            conflict_resp = await client.post(
                "/v1/events",
                json={**payload_body, "conversation_id": "conv-runtime-1"},
                headers={**auth_headers, "X-Idempotency-Key": "runtime-key-2"},
            )
            assert conflict_resp.status_code == 500
            assert conflict_resp.json()["error_code"] == "AUDIT_IDEMPOTENCY_CONFLICT"
