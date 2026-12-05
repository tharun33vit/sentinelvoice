"""Integration tests for FastAPI application startup, health, and readiness probes."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

from sentinelvoice import __phase__
from sentinelvoice.config.settings import Settings
from sentinelvoice.domain.models import NormalizedConversationEvent
from sentinelvoice.ingestion.interfaces import IngestionReceipt
from sentinelvoice.main import create_app


class _ProbeStubRepository:
    """Minimal repository stub for testing /readyz probe wiring without PostgreSQL."""

    def __init__(self, *, healthy: bool) -> None:
        self._healthy = healthy

    async def ping(self) -> bool:
        return self._healthy

    async def persist_event_and_outbox(
        self,
        *,
        event: NormalizedConversationEvent,
        outbox_id: object,
    ) -> IngestionReceipt:
        raise NotImplementedError


@asynccontextmanager
async def _lifespan_client(app: FastAPI) -> AsyncIterator[AsyncClient]:
    """Run real FastAPI lifespan alongside httpx.AsyncClient over ASGITransport."""
    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            yield client


@pytest.mark.integration
async def test_app_startup_and_health_endpoints(test_settings: Settings) -> None:
    """FastAPI lifespan boots cleanly and exposes /healthz and /readyz."""
    healthy_app = create_app(
        settings=test_settings,
        ingestion_repository=_ProbeStubRepository(healthy=True),
    )
    async with _lifespan_client(healthy_app) as client:
        health_resp = await client.get("/healthz")
        assert health_resp.status_code == 200
        body = health_resp.json()
        assert body["status"] == "ok"
        assert body["env"] == "test"
        assert body["policy_version"] == test_settings.active_policy_version
        assert body["phase"] == __phase__
        assert body["phase"] == "phase-2-stage-7"
        assert body["phase"] != "phase-1-ingestion"

        ready_resp = await client.get("/readyz")
        assert ready_resp.status_code == 200
        ready_body = ready_resp.json()
        assert ready_body["ready"] is True
        assert ready_body["database_configured"] is True
        assert ready_body["database_probe"] == "ok"


@pytest.mark.integration
async def test_readyz_returns_503_when_database_unreachable(test_settings: Settings) -> None:
    """Readiness probe must return 503 when PostgreSQL is unreachable."""
    unhealthy_app = create_app(
        settings=test_settings,
        ingestion_repository=_ProbeStubRepository(healthy=False),
    )
    async with _lifespan_client(unhealthy_app) as client:
        ready_resp = await client.get("/readyz")
        assert ready_resp.status_code == 503
        ready_body = ready_resp.json()
        assert ready_body["ready"] is False
        assert ready_body["database_probe"] == "unreachable"


@pytest.mark.integration
async def test_readyz_returns_503_before_lifespan_initializes_runtime(
    test_settings: Settings,
) -> None:
    """Unbooted production app must report 503 from /readyz instead of crashing."""
    app = create_app(settings=test_settings)
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        ready_resp = await client.get("/readyz")
        assert ready_resp.status_code == 503
        ready_body = ready_resp.json()
        assert ready_body["ready"] is False
        assert ready_body["database_probe"] == "repository_not_configured"
