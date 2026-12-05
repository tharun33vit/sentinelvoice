"""Unit tests for the reproducible SentinelVoice demo module and CLI safety controls."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from fastapi import FastAPI

import sentinelvoice.demo as demo_module
from sentinelvoice.audit.models import AuditChainVerificationReport, AuditEventCategory
from sentinelvoice.config.settings import Settings
from sentinelvoice.demo import (
    DemoConfig,
    DemoConfigurationError,
    DemoExecutionError,
    DemoResult,
    format_demo_report,
    main,
    redact_database_url,
    resolve_demo_config,
    run_demo,
    sanitize_secrets,
    wait_for_outbox_completion,
)
from sentinelvoice.domain.models import EventStatus, EventType, OutboxStatus
from sentinelvoice.ingestion.interfaces import IngestionReceipt
from sentinelvoice.invariant_engine.models import ConversationState
from sentinelvoice.persistence.models import (
    AuditRecordORM,
    ConversationORM,
    OutboxEventORM,
    OutboxProcessingReceiptORM,
)


@pytest.mark.unit
def test_resolve_demo_config_requires_explicit_database_url_and_never_uses_defaults(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Demo config must fail closed if SENTINELVOICE_DATABASE_URL is absent."""
    monkeypatch.delenv("SENTINELVOICE_DATABASE_URL", raising=False)
    monkeypatch.delenv("SENTINELVOICE_API_BEARER_TOKEN", raising=False)
    missing_env = tmp_path / ".env"

    with pytest.raises(DemoConfigurationError, match="SENTINELVOICE_DATABASE_URL"):
        resolve_demo_config(dotenv_path=missing_env)

    # Empty or invalid-scheme URL in .env also fails clearly
    missing_env.write_text("SENTINELVOICE_DATABASE_URL=sqlite:///./bad.db\n", encoding="utf-8")
    with pytest.raises(DemoConfigurationError, match="postgresql\\+asyncpg://"):
        resolve_demo_config(dotenv_path=missing_env)


@pytest.mark.unit
def test_resolve_demo_config_generates_ephemeral_token_and_redacts_secrets(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Missing API token triggers ephemeral in-memory secret that never appears in output."""
    monkeypatch.delenv("SENTINELVOICE_DATABASE_URL", raising=False)
    monkeypatch.delenv("SENTINELVOICE_API_BEARER_TOKEN", raising=False)
    dotenv = tmp_path / ".env"
    dotenv.write_text(
        'SENTINELVOICE_DATABASE_URL="postgresql+asyncpg://demo_user:TopSecretPass99@db.host:5432/sv_demo"\n',
        encoding="utf-8",
    )

    cfg = resolve_demo_config(dotenv_path=dotenv)
    assert cfg.using_ephemeral_token is True
    assert len(cfg.bearer_token) >= 32
    assert cfg.database_url.endswith("/sv_demo")

    redacted = redact_database_url(cfg.database_url)
    assert redacted == "postgresql+asyncpg://<redacted>@db.host:5432/sv_demo"
    assert "TopSecretPass99" not in redacted
    assert "demo_user" not in redacted

    scrubbed = sanitize_secrets(
        f"Error connecting to {cfg.database_url} with token {cfg.bearer_token}",
        secrets_to_mask=(cfg.bearer_token, "TopSecretPass99", "demo_user"),
    )
    assert "TopSecretPass99" not in scrubbed
    assert cfg.bearer_token not in scrubbed

    sample = DemoResult(
        conversation_id="demo-conv-1",
        event_id=str(uuid4()),
        outbox_event_id=str(uuid4()),
        redacted_database_url=redacted,
        using_ephemeral_token=True,
        api_ingestion_passed=True,
        idempotency_replay_passed=True,
        outbox_worker_passed=True,
        processing_receipt_passed=True,
        conversation_state_passed=True,
        audit_persistence_passed=True,
        audit_verification_passed=True,
        outbox_status="completed",
        receipt_count=1,
        conversation_state="active",
        conversation_version=2,
        audit_records_for_conversation=3,
        verified_chain_records=3,
        runtime_seconds=0.42,
    )
    rendered = format_demo_report(sample)
    assert "TopSecretPass99" not in rendered
    assert cfg.bearer_token not in rendered
    assert "API ingestion: PASS" in rendered
    assert "Audit verification: PASS" in rendered

    monkeypatch.setattr(
        demo_module,
        "resolve_demo_config",
        lambda **kwargs: (_ for _ in ()).throw(DemoConfigurationError("missing url")),
    )
    assert main(["--check-config"]) == 2
    _ = capsys.readouterr()


@pytest.mark.unit
async def test_wait_for_outbox_completion_handles_timeout_dead_letter_and_fatal_worker() -> None:
    """Outbox polling fails fast on fatal worker/dead-letter and times out deterministically."""
    ingestion_id = uuid4()

    class _FakeScalarResult:
        def __init__(self, row: object | None) -> None:
            self._row = row

        def scalar_one_or_none(self) -> object | None:
            return self._row

    class _FakeSession:
        def __init__(self, row: object | None) -> None:
            self._row = row

        async def __aenter__(self) -> _FakeSession:
            return self

        async def __aexit__(self, *args: object) -> None:
            return None

        async def execute(self, _stmt: object) -> _FakeScalarResult:
            return _FakeScalarResult(self._row)

    # 1. Worker fatal error
    with pytest.raises(DemoExecutionError, match="fatal"):
        await wait_for_outbox_completion(
            session_factory=lambda: _FakeSession(None),  # type: ignore[arg-type]
            ingestion_event_id=ingestion_id,
            worker=SimpleNamespace(fatal_error="DatabaseUnavailableError", is_running=False),
            timeout_seconds=1.0,
        )

    # 2. Dead-lettered outbox row
    dl_row = SimpleNamespace(status=OutboxStatus.DEAD_LETTER.value, last_error_code="BAD_PAYLOAD")
    with pytest.raises(DemoExecutionError, match="dead_letter"):
        await wait_for_outbox_completion(
            session_factory=lambda: _FakeSession(dl_row),  # type: ignore[arg-type]
            ingestion_event_id=ingestion_id,
            worker=SimpleNamespace(fatal_error=None, is_running=True),
            timeout_seconds=1.0,
        )

    # 3. Worker stopped prematurely
    pending_row = SimpleNamespace(status=OutboxStatus.PENDING.value, last_error_code=None)
    with pytest.raises(DemoExecutionError, match="stopped before completing"):
        await wait_for_outbox_completion(
            session_factory=lambda: _FakeSession(pending_row),  # type: ignore[arg-type]
            ingestion_event_id=ingestion_id,
            worker=SimpleNamespace(fatal_error=None, is_running=False),
            timeout_seconds=1.0,
        )

    # 4. Bounded timeout when row stays pending
    with pytest.raises(TimeoutError, match="Timed out"):
        await wait_for_outbox_completion(
            session_factory=lambda: _FakeSession(pending_row),  # type: ignore[arg-type]
            ingestion_event_id=ingestion_id,
            worker=SimpleNamespace(fatal_error=None, is_running=True),
            timeout_seconds=0.05,
            poll_interval_seconds=0.01,
        )


@pytest.mark.unit
async def test_run_demo_exercises_full_flow_and_cleans_up_on_shutdown(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """run_demo verifies HTTP 202/200, outbox, receipt, state, audits, verification & shutdown."""
    monkeypatch.delenv("SENTINELVOICE_DATABASE_URL", raising=False)
    monkeypatch.delenv("SENTINELVOICE_API_BEARER_TOKEN", raising=False)
    dotenv = tmp_path / ".env"
    dotenv.write_text(
        "SENTINELVOICE_DATABASE_URL=postgresql+asyncpg://user:pass_val@localhost:5432/sv_unit\n",
        encoding="utf-8",
    )
    cfg = resolve_demo_config(dotenv_path=dotenv, worker_timeout_seconds=2.0)

    state_store: dict[str, Any] = {
        "events": {},
        "outbox": None,
        "receipts": [],
        "conv": None,
        "audits": [],
    }

    class _FakeWorker:
        def __init__(self) -> None:
            self.is_running = True
            self.fatal_error: str | None = None

    class _FakeResult:
        def __init__(self, *, single: Any = None, rows: list[Any] | None = None) -> None:
            self._single = single
            self._rows = rows or []

        def scalar_one_or_none(self) -> Any:
            return self._single

        def scalars(self) -> _FakeResult:
            return self

        def all(self) -> list[Any]:
            return list(self._rows)

    class _FakeSession:
        async def __aenter__(self) -> _FakeSession:
            return self

        async def __aexit__(self, *args: object) -> None:
            return None

        async def execute(self, stmt: Any) -> _FakeResult:
            sql_text = str(stmt)
            if OutboxEventORM.__tablename__ in sql_text:
                return _FakeResult(single=state_store["outbox"])
            if OutboxProcessingReceiptORM.__tablename__ in sql_text:
                return _FakeResult(rows=state_store["receipts"])
            if ConversationORM.__tablename__ in sql_text:
                return _FakeResult(single=state_store["conv"])
            if AuditRecordORM.__tablename__ in sql_text:
                return _FakeResult(rows=state_store["audits"])
            raise AssertionError(f"Unexpected query: {sql_text}")

    class _FakeIngestionService:
        async def ingest(self, *, idempotency_key: str, payload: Any) -> IngestionReceipt:
            now = datetime.now(UTC)
            existing = state_store["events"].get(idempotency_key)
            if existing is not None:
                return IngestionReceipt(
                    event_id=existing["event_id"],
                    outbox_event_id=existing["outbox_id"],
                    conversation_id=payload.conversation_id,
                    event_type=EventType.CONVERSATION_STARTED,
                    payload_digest="a" * 64,
                    status=EventStatus.PENDING,
                    received_at=now,
                    deduplicated=True,
                )
            event_id = uuid4()
            outbox_id = uuid4()
            state_store["events"][idempotency_key] = {
                "event_id": event_id,
                "outbox_id": outbox_id,
            }
            # Simulate background OutboxWorker finishing asynchronously before poll completes
            state_store["outbox"] = SimpleNamespace(
                id=outbox_id,
                ingestion_event_id=event_id,
                status=OutboxStatus.COMPLETED.value,
                last_error_code=None,
                processed_at=now,
            )
            state_store["receipts"] = [
                SimpleNamespace(ingestion_event_id=event_id, outbox_event_id=outbox_id)
            ]
            state_store["conv"] = SimpleNamespace(
                conversation_id=payload.conversation_id,
                current_state=ConversationState.ACTIVE.value,
                state_version=2,
            )
            state_store["audits"] = [
                SimpleNamespace(event_type=AuditEventCategory.INGESTION_ACCEPTED.value),
                SimpleNamespace(event_type=AuditEventCategory.CONVERSATION_STATE_CHANGED.value),
                SimpleNamespace(event_type=AuditEventCategory.CONVERSATION_STATE_CHANGED.value),
            ]
            return IngestionReceipt(
                event_id=event_id,
                outbox_event_id=outbox_id,
                conversation_id=payload.conversation_id,
                event_type=EventType.CONVERSATION_STARTED,
                payload_digest="a" * 64,
                status=EventStatus.PENDING,
                received_at=now,
                deduplicated=False,
            )

    class _FakeAuditService:
        async def verify_chain(self) -> AuditChainVerificationReport:
            now = datetime.now(UTC)
            return AuditChainVerificationReport(
                valid=True,
                checked_records=3,
                start_sequence=1,
                end_sequence=3,
                expected_anchor_hash="0" * 64,
                latest_hash="b" * 64,
                first_invalid=None,
                verified_at=now,
            )

    def _build_stub_app(settings: Settings) -> FastAPI:
        worker = _FakeWorker()

        @asynccontextmanager
        async def _lifespan(app_inst: FastAPI) -> AsyncIterator[None]:
            app_inst.state.outbox_worker = worker
            app_inst.state.session_factory = lambda: _FakeSession()
            app_inst.state.audit_service = _FakeAuditService()
            app_inst.state.db_engine = object()
            app_inst.state.ingestion_service = _FakeIngestionService()
            try:
                yield
            finally:
                worker.is_running = False
                app_inst.state.db_engine = None
                app_inst.state.outbox_worker = None

        from sentinelvoice.api.routes import router as system_router
        from sentinelvoice.main import create_app as real_create_app

        _ = system_router, real_create_app
        stub_app = FastAPI(lifespan=_lifespan)
        stub_app.state.settings = settings
        stub_app.include_router(system_router)
        return stub_app

    result = await run_demo(cfg, app_builder=_build_stub_app, poll_interval_seconds=0.01)
    assert result.exit_code == 0
    assert result.api_ingestion_passed is True
    assert result.idempotency_replay_passed is True
    assert result.outbox_worker_passed is True
    assert result.processing_receipt_passed is True
    assert result.conversation_state_passed is True
    assert result.audit_persistence_passed is True
    assert result.audit_verification_passed is True
    assert result.conversation_state == "active"
    assert result.conversation_version == 2
    assert result.audit_records_for_conversation == 3
    assert result.verified_chain_records == 3


@pytest.mark.unit
async def test_probe_database_retries_and_disposes_engines(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """probe_database retries transient failures within wait_seconds and always disposes."""
    cfg = DemoConfig(
        database_url="postgresql+asyncpg://u:SuperSecret99@127.0.0.1:5432/sv_probe",
        bearer_token="ephemeral-token-test",
        using_ephemeral_token=True,
        env="test",
        log_level="WARNING",
        active_policy_version="v1.0.0",
        worker_timeout_seconds=5.0,
        dotenv_path=None,
    )
    attempts = 0
    disposals = 0

    class _FakeConn:
        async def __aenter__(self) -> _FakeConn:
            return self

        async def __aexit__(self, *args: object) -> None:
            return None

        async def execute(self, _stmt: object) -> None:
            nonlocal attempts
            attempts += 1
            if attempts < 2:
                raise ConnectionRefusedError("SuperSecret99 connection refused")

    class _FakeEngine:
        def connect(self) -> _FakeConn:
            return _FakeConn()

        async def dispose(self) -> None:
            nonlocal disposals
            disposals += 1

    monkeypatch.setattr(demo_module, "build_async_engine", lambda _settings: _FakeEngine())
    await demo_module.probe_database(cfg, wait_seconds=2.0, poll_interval_seconds=0.01)
    assert attempts == 2
    assert disposals == 2

    # Single-shot failure sanitizes secrets cleanly
    attempts = -10
    with pytest.raises(DemoExecutionError) as exc_fail:
        await demo_module.probe_database(cfg, wait_seconds=0.0)
    assert "SuperSecret99" not in str(exc_fail.value)
    assert disposals == 3


@pytest.mark.unit
async def test_probe_database_cancellation_disposes_hanging_engine(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Timeout cancellation during probe_database connect still disposes engine."""
    import asyncio

    cfg = DemoConfig(
        database_url="postgresql+asyncpg://u:SuperSecret99@127.0.0.1:5432/sv_hang",
        bearer_token="ephemeral-token-test",
        using_ephemeral_token=True,
        env="test",
        log_level="WARNING",
        active_policy_version="v1.0.0",
        worker_timeout_seconds=5.0,
        dotenv_path=None,
    )
    disposals = 0

    class _HangingConn:
        async def __aenter__(self) -> _HangingConn:
            await asyncio.sleep(5.0)
            return self

        async def __aexit__(self, *args: object) -> None:
            return None

    class _HangingEngine:
        def connect(self) -> _HangingConn:
            return _HangingConn()

        async def dispose(self) -> None:
            nonlocal disposals
            disposals += 1

    monkeypatch.setattr(demo_module, "build_async_engine", lambda _settings: _HangingEngine())
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(
            demo_module.probe_database(cfg, wait_seconds=2.0, poll_interval_seconds=0.05),
            timeout=0.08,
        )
    assert disposals == 1


@pytest.mark.unit
def test_main_enforces_global_timeout_and_cleans_real_lifespan_worker_and_engine(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Real run_demo timeout cancels active lifespan, stops OutboxWorker, and disposes engine."""
    from unittest.mock import AsyncMock, MagicMock

    from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

    from sentinelvoice.main import create_app as real_create_app
    from sentinelvoice.observability.metrics import InMemoryMetricsRecorder
    from sentinelvoice.persistence.interfaces import OutboxClaimBatch
    from sentinelvoice.processing.worker import OutboxWorker, OutboxWorkerConfig
    from sentinelvoice.runtime import compose_runtime_container

    dotenv = tmp_path / ".env"
    dotenv.write_text(
        "SENTINELVOICE_DATABASE_URL="
        "postgresql+asyncpg://demo_u:TopSecretTimeout99@127.0.0.1:5432/sv_timeout\n",
        encoding="utf-8",
    )
    cfg = resolve_demo_config(dotenv_path=dotenv)
    monkeypatch.setattr(demo_module, "resolve_demo_config", lambda **_kw: cfg)

    captured_state: dict[str, Any] = {
        "disposed": False,
        "worker_stopped": False,
        "worker_was_running": False,
    }

    def _custom_runtime_builder(runtime_settings: Settings) -> Any:
        fake_engine = MagicMock(spec=AsyncEngine)

        async def _dispose() -> None:
            captured_state["disposed"] = True

        fake_engine.dispose = AsyncMock(side_effect=_dispose)

        class _NullScalarResult:
            def scalar_one_or_none(self) -> None:
                return None

        class _NullSession:
            async def __aenter__(self) -> _NullSession:
                return self

            async def __aexit__(self, *args: object) -> None:
                return None

            async def execute(self, _stmt: object) -> _NullScalarResult:
                return _NullScalarResult()

        fake_sf = MagicMock(spec=async_sessionmaker[AsyncSession], return_value=_NullSession())
        container = compose_runtime_container(
            settings=runtime_settings,
            db_engine=fake_engine,
            session_factory_builder=lambda _eng: fake_sf,
        )

        # Replace worker/ingestion with non-DB doubles inside the REAL OutboxWorker lifecycle
        class _IdleOutboxRepo:
            async def claim_batch(self, **_kw: object) -> OutboxClaimBatch:
                return OutboxClaimBatch(records=(), reclaimed_count=0, dead_lettered_count=0)

        class _NeverFinishIngest:
            def __init__(self) -> None:
                self._seen: dict[str, tuple[Any, Any]] = {}
                self._audit_service = container.audit_service
                self._uow = container.unit_of_work

            async def ingest(self, *, idempotency_key: str, payload: Any) -> IngestionReceipt:
                existing = self._seen.get(idempotency_key)
                if existing is not None:
                    ev_id, ob_id = existing
                    return IngestionReceipt(
                        event_id=ev_id,
                        outbox_event_id=ob_id,
                        conversation_id=payload.conversation_id,
                        event_type=EventType.CONVERSATION_STARTED,
                        payload_digest="a" * 64,
                        status=EventStatus.PENDING,
                        received_at=datetime.now(UTC),
                        deduplicated=True,
                    )
                ev_id = uuid4()
                ob_id = uuid4()
                self._seen[idempotency_key] = (ev_id, ob_id)
                return IngestionReceipt(
                    event_id=ev_id,
                    outbox_event_id=ob_id,
                    conversation_id=payload.conversation_id,
                    event_type=EventType.CONVERSATION_STARTED,
                    payload_digest="a" * 64,
                    status=EventStatus.PENDING,
                    received_at=datetime.now(UTC),
                    deduplicated=False,
                )

        real_worker = OutboxWorker(
            outbox_repository=_IdleOutboxRepo(),  # type: ignore[arg-type]
            handler=container.outbox_handler,
            config=OutboxWorkerConfig(poll_interval_seconds=0.05),
            metrics=InMemoryMetricsRecorder(),
            audit_service=container.audit_service,
        )
        orig_stop = real_worker.stop

        async def _tracked_stop(*, timeout_seconds: float = 10.0) -> None:
            captured_state["worker_was_running"] = real_worker.is_running
            await orig_stop(timeout_seconds=timeout_seconds)
            captured_state["worker_stopped"] = not real_worker.is_running

        monkeypatch.setattr(real_worker, "stop", _tracked_stop)
        container.outbox_worker = real_worker
        container.ingestion_service = _NeverFinishIngest()  # type: ignore[assignment]
        return container

    def _app_with_real_lifespan(settings: Settings) -> FastAPI:
        return real_create_app(settings=settings, runtime_builder=_custom_runtime_builder)

    real_run_demo = demo_module.run_demo
    monkeypatch.setattr(
        demo_module,
        "run_demo",
        lambda c: real_run_demo(c, app_builder=_app_with_real_lifespan, poll_interval_seconds=0.02),
    )

    exit_code = main(["--timeout-seconds", "0.25"])
    captured = capsys.readouterr()
    assert exit_code == 124, f"stderr={captured.err}"
    assert "TIMEOUT ERROR" in captured.err
    assert "phase=demo-execution" in captured.err
    assert "TopSecretTimeout99" not in captured.err
    assert cfg.bearer_token not in captured.err
    assert captured_state["worker_was_running"] is True
    assert captured_state["worker_stopped"] is True
    assert captured_state["disposed"] is True


@pytest.mark.unit
def test_lockfiles_utf8_no_bom_docker_pinning_and_prod_auth_fail_closed() -> None:
    """Lockfiles must be UTF-8 no-BOM, demo lockfile complete, and prod auth fail-closed."""
    from pydantic import ValidationError

    repo_root = Path(__file__).resolve().parents[2]
    for name in (
        "pyproject.toml",
        "requirements.txt",
        "requirements-dev.txt",
        "requirements-runtime.lock",
        "requirements-demo.lock",
        "requirements.lock",
        "Dockerfile",
        "docker-compose.yml",
        "docker-compose.test.yml",
        "README.md",
    ):
        raw = (repo_root / name).read_bytes()
        assert not raw.startswith((b"\xff\xfe", b"\xfe\xff", b"\xef\xbb\xbf")), f"BOM in {name}"
        raw.decode("utf-8")

    def _parse_pins(filename: str) -> dict[str, str]:
        txt = (repo_root / filename).read_text(encoding="utf-8")
        return {
            line.split("==", 1)[0].strip().lower(): line.split("==", 1)[1].split(";", 1)[0].strip()
            for line in txt.splitlines()
            if "==" in line
        }

    rt_lines = _parse_pins("requirements-runtime.lock")
    demo_lines = _parse_pins("requirements-demo.lock")
    lock_lines = _parse_pins("requirements.lock")

    assert rt_lines.get("setuptools") == "84.2.1"
    for pkg, ver in rt_lines.items():
        assert demo_lines.get(pkg) == ver
        assert lock_lines.get(pkg) == ver
    for demo_pkg in ("httpx", "httpcore", "certifi"):
        assert demo_pkg in demo_lines
        assert demo_lines[demo_pkg] == lock_lines[demo_pkg]

    compose_text = (repo_root / "docker-compose.yml").read_text(encoding="utf-8")
    assert "SENTINELVOICE_API_BEARER_TOKEN: ${SENTINELVOICE_API_BEARER_TOKEN:?" in compose_text
    assert "sentinelvoice-local-compose-dev-token" not in compose_text

    test_compose_text = (repo_root / "docker-compose.test.yml").read_text(encoding="utf-8")
    assert "requirements.lock" in test_compose_text
    assert "requirements-dev.txt" not in test_compose_text

    # Confirm production/staging Settings still fail closed without a bearer token
    for env_name in ("production", "staging"):
        with pytest.raises(ValidationError):
            Settings(_env_file=None, env=env_name, api_bearer_token=None)
