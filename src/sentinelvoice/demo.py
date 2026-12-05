"""Reproducible end-to-end SentinelVoice demo running real FastAPI lifespan and PostgreSQL."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import os
import re
import secrets
import sys
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit
from uuid import UUID, uuid4

from alembic import command as alembic_command
from alembic.config import Config as AlembicConfig
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from sentinelvoice.audit.models import AuditEventCategory
from sentinelvoice.config.settings import Settings
from sentinelvoice.domain.models import OutboxStatus
from sentinelvoice.invariant_engine.models import ConversationState
from sentinelvoice.persistence.engine import build_async_engine
from sentinelvoice.persistence.models import (
    AuditRecordORM,
    ConversationORM,
    OutboxEventORM,
    OutboxProcessingReceiptORM,
)

_REPO_ROOT = Path(__file__).resolve().parents[2]
_CREDENTIAL_URL_RE = re.compile(r"([a-zA-Z0-9_+.-]+://)([^\s/@:]+:[^\s/@]+)@")


class DemoConfigurationError(RuntimeError):
    """Raised when required SentinelVoice demo database or security config is invalid."""


class DemoExecutionError(RuntimeError):
    """Raised when any live API, outbox, persistence, or verification step fails."""


@dataclass(frozen=True, slots=True)
class DemoConfig:
    """Validated runtime configuration resolved from environment variables or `.env`."""

    database_url: str
    bearer_token: str
    using_ephemeral_token: bool
    env: str
    log_level: str
    active_policy_version: str
    worker_timeout_seconds: float
    dotenv_path: Path | None


@dataclass(frozen=True, slots=True)
class DemoResult:
    """Structured outcome metrics from an end-to-end SentinelVoice demo execution."""

    conversation_id: str
    event_id: str
    outbox_event_id: str
    redacted_database_url: str
    using_ephemeral_token: bool
    api_ingestion_passed: bool
    idempotency_replay_passed: bool
    outbox_worker_passed: bool
    processing_receipt_passed: bool
    conversation_state_passed: bool
    audit_persistence_passed: bool
    audit_verification_passed: bool
    outbox_status: str
    receipt_count: int
    conversation_state: str
    conversation_version: int
    audit_records_for_conversation: int
    verified_chain_records: int
    runtime_seconds: float
    exit_code: int = 0


def redact_database_url(raw_url: str) -> str:
    """Mask database credentials inside PostgreSQL URLs prior to console output."""
    if not raw_url:
        return "<unset>"
    try:
        parsed = urlsplit(raw_url)
        host_part = parsed.hostname or "unknown-host"
        if parsed.port is not None:
            host_part = f"{host_part}:{parsed.port}"
        netloc = f"<redacted>@{host_part}" if parsed.username or parsed.password else host_part
        return urlunsplit((parsed.scheme, netloc, parsed.path, "", ""))
    except ValueError:
        return "<redacted-url>"


def sanitize_secrets(value: str, *, secrets_to_mask: tuple[str, ...] = ()) -> str:
    """Remove credential URLs and known secrets from diagnostic error messages."""
    sanitized = _CREDENTIAL_URL_RE.sub(r"\1<redacted>@", value)
    for secret in secrets_to_mask:
        if secret and len(secret) >= 3:
            sanitized = sanitized.replace(secret, "<redacted>")
    return sanitized


def _secret_substrings(config: DemoConfig) -> tuple[str, ...]:
    parsed = urlsplit(config.database_url)
    candidates = [config.bearer_token]
    if parsed.password:
        candidates.append(parsed.password)
    if parsed.username:
        candidates.append(parsed.username)
    return tuple(candidates)


def _parse_dotenv_file(path: Path) -> dict[str, str]:
    """Parse key=value pairs from `.env` cleanly without modifying process environment."""
    if not path.is_file():
        return {}
    parsed: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        clean_key = key.strip()
        if clean_key.startswith("export "):
            clean_key = clean_key.removeprefix("export ").strip()
        clean_val = val.strip()
        if len(clean_val) >= 2 and clean_val[0] == clean_val[-1] and clean_val[0] in ("'", '"'):
            clean_val = clean_val[1:-1]
        parsed[clean_key] = clean_val
    return parsed


def _resolve_setting(
    key: str,
    *,
    dotenv_values: dict[str, str],
    default: str = "",
) -> str:
    env_val = os.environ.get(key)
    if env_val is not None and env_val.strip():
        return env_val.strip()
    file_val = dotenv_values.get(key, "").strip()
    if file_val:
        return file_val
    return default


def resolve_demo_config(
    *,
    dotenv_path: Path | None = None,
    worker_timeout_seconds: float = 20.0,
) -> DemoConfig:
    """Resolve database URL and API credentials explicitly without silent default fallback."""
    resolved_dotenv = dotenv_path if dotenv_path is not None else (_REPO_ROOT / ".env")
    dotenv_values = _parse_dotenv_file(resolved_dotenv)

    db_url = _resolve_setting("SENTINELVOICE_DATABASE_URL", dotenv_values=dotenv_values)
    if not db_url:
        raise DemoConfigurationError(
            "Missing database configuration: set SENTINELVOICE_DATABASE_URL in your environment "
            "or define SENTINELVOICE_DATABASE_URL in .env "
            "(for local PostgreSQL use 127.0.0.1:5432; on Docker hosts run "
            "'docker compose up -d postgres' and point SENTINELVOICE_DATABASE_URL at "
            "127.0.0.1:5432)."
        )
    if not db_url.startswith("postgresql+asyncpg://"):
        raise DemoConfigurationError(
            "SENTINELVOICE_DATABASE_URL must use the 'postgresql+asyncpg://' driver scheme."
        )

    env_name = _resolve_setting(
        "SENTINELVOICE_ENV", dotenv_values=dotenv_values, default="development"
    )
    log_level = _resolve_setting(
        "SENTINELVOICE_LOG_LEVEL", dotenv_values=dotenv_values, default="WARNING"
    )
    policy_version = _resolve_setting(
        "SENTINELVOICE_ACTIVE_POLICY_VERSION",
        dotenv_values=dotenv_values,
        default="v1.0.0",
    )

    configured_token = _resolve_setting(
        "SENTINELVOICE_API_BEARER_TOKEN", dotenv_values=dotenv_values
    )
    if configured_token:
        bearer_token = configured_token
        using_ephemeral_token = False
    else:
        bearer_token = secrets.token_urlsafe(32)
        using_ephemeral_token = True

    return DemoConfig(
        database_url=db_url,
        bearer_token=bearer_token,
        using_ephemeral_token=using_ephemeral_token,
        env=env_name,
        log_level=log_level,
        active_policy_version=policy_version,
        worker_timeout_seconds=worker_timeout_seconds,
        dotenv_path=resolved_dotenv if resolved_dotenv.is_file() else None,
    )


@contextlib.contextmanager
def _temporary_bearer_env_if_needed(config: DemoConfig) -> Iterator[None]:
    """Populate ephemeral Bearer token only while importing Settings-bound modules in prod."""
    previous = os.environ.get("SENTINELVOICE_API_BEARER_TOKEN")
    injected = False
    if (
        config.using_ephemeral_token
        and config.env in ("production", "staging")
        and (previous is None or not previous.strip())
    ):
        os.environ["SENTINELVOICE_API_BEARER_TOKEN"] = config.bearer_token
        injected = True
    try:
        yield
    finally:
        if injected:
            if previous is None:
                os.environ.pop("SENTINELVOICE_API_BEARER_TOKEN", None)
            else:
                os.environ["SENTINELVOICE_API_BEARER_TOKEN"] = previous


def _build_runtime_settings(config: DemoConfig) -> Settings:
    return Settings(
        _env_file=config.dotenv_path,
        env=config.env,
        log_level=config.log_level,
        database_url=config.database_url,
        active_policy_version=config.active_policy_version,
        api_auth_enabled=True,
        api_bearer_token=SecretStr(config.bearer_token),
        outbox_worker_enabled=True,
        outbox_shutdown_timeout_seconds=10.0,
    )


async def probe_database(
    config: DemoConfig,
    *,
    wait_seconds: float = 0.0,
    poll_interval_seconds: float = 0.5,
) -> None:
    """Verify PostgreSQL connectivity (`SELECT 1`), optionally retrying until deadline."""
    deadline = time.monotonic() + max(0.0, wait_seconds)
    attempt = 0

    while True:
        attempt += 1
        remaining = deadline - time.monotonic()
        per_attempt_timeout = min(5.0, remaining) if wait_seconds > 0.0 else 5.0
        if wait_seconds > 0.0 and per_attempt_timeout <= 0.0:
            raise TimeoutError(
                f"Timed out after {wait_seconds:.1f}s waiting for PostgreSQL connectivity."
            )

        engine: AsyncEngine = build_async_engine(_build_runtime_settings(config))
        try:
            async with engine.connect() as conn:
                await asyncio.wait_for(conn.execute(text("SELECT 1")), timeout=per_attempt_timeout)
            return
        except TimeoutError as exc:
            if wait_seconds <= 0.0 or time.monotonic() >= deadline:
                raise TimeoutError(
                    f"PostgreSQL connectivity probe timed out on attempt {attempt}."
                ) from exc
        except Exception as exc:
            if wait_seconds <= 0.0 or time.monotonic() >= deadline:
                safe_detail = sanitize_secrets(str(exc), secrets_to_mask=_secret_substrings(config))
                raise DemoExecutionError(
                    f"PostgreSQL connectivity check failed ({type(exc).__name__}): {safe_detail}"
                ) from exc
        finally:
            await engine.dispose()

        sleep_for = min(poll_interval_seconds, max(0.05, deadline - time.monotonic()))
        if sleep_for > 0.0:
            await asyncio.sleep(sleep_for)


def apply_migrations_sync(config: DemoConfig) -> None:
    """Run `alembic upgrade head` synchronously against configured PostgreSQL database."""
    try:
        cfg = AlembicConfig(str(_REPO_ROOT / "alembic.ini"))
        cfg.set_main_option("script_location", str(_REPO_ROOT / "alembic"))
        cfg.cmd_opts = type("CmdOpts", (), {"x": [f"db_url={config.database_url}"]})()
        alembic_command.upgrade(cfg, "head")
    except Exception as exc:
        safe_detail = sanitize_secrets(str(exc), secrets_to_mask=_secret_substrings(config))
        raise DemoExecutionError(
            f"Alembic migration check/upgrade failed ({type(exc).__name__}): {safe_detail}"
        ) from exc


async def wait_for_outbox_completion(
    *,
    session_factory: async_sessionmaker[AsyncSession],
    ingestion_event_id: UUID,
    worker: Any,
    timeout_seconds: float = 20.0,
    poll_interval_seconds: float = 0.05,
) -> OutboxEventORM:
    """Poll PostgreSQL outbox row within a bounded timeout until COMPLETED or failure."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout_seconds
    row: OutboxEventORM | None = None

    while True:
        fatal_error = getattr(worker, "fatal_error", None)
        if fatal_error is not None:
            raise DemoExecutionError(f"OutboxWorker stopped fatally: {fatal_error}.")

        async with session_factory() as session:
            row = (
                await session.execute(
                    select(OutboxEventORM).where(
                        OutboxEventORM.ingestion_event_id == ingestion_event_id
                    )
                )
            ).scalar_one_or_none()

        if row is not None:
            if row.status == OutboxStatus.COMPLETED.value:
                return row
            if row.status == OutboxStatus.DEAD_LETTER.value:
                raise DemoExecutionError(
                    "Outbox event transitioned to dead_letter "
                    f"(last_error_code={row.last_error_code})."
                )

        if not getattr(worker, "is_running", False):
            raise DemoExecutionError(
                "OutboxWorker stopped before completing outbox event processing."
            )
        if loop.time() >= deadline:
            last_status = row.status if row is not None else "missing"
            raise TimeoutError(
                f"Timed out after {timeout_seconds:.1f}s waiting for outbox completion "
                f"(last status={last_status})."
            )
        await asyncio.sleep(poll_interval_seconds)


async def run_demo(
    config: DemoConfig,
    *,
    app_builder: Callable[[Settings], FastAPI] | None = None,
    poll_interval_seconds: float = 0.05,
) -> DemoResult:
    """Run real SentinelVoice FastAPI lifespan + OutboxWorker demo end to end."""
    started = time.perf_counter()
    with _temporary_bearer_env_if_needed(config):
        if app_builder is None:
            from sentinelvoice.main import create_app as default_create_app

            resolved_builder: Callable[[Settings], FastAPI] = default_create_app
        else:
            resolved_builder = app_builder

        runtime_settings = _build_runtime_settings(config)
        app = resolved_builder(runtime_settings)

    conversation_id = f"demo-conv-{uuid4().hex[:12]}"
    idempotency_key = f"demo-idem-{uuid4().hex}"
    now_iso = datetime.now(UTC).isoformat()
    payload: dict[str, Any] = {
        "source_system": "sentinelvoice-cli-demo",
        "conversation_id": conversation_id,
        "agent_id": "voice-agent-demo-01",
        "event_type": "conversation.started",
        "occurred_at": now_iso,
        "turns": [
            {
                "turn_index": 0,
                "speaker": "caller",
                "text": "Hello, I would like to check my account verification status.",
                "timestamp_utc": now_iso,
            }
        ],
        "metadata": {
            "channel": "synthetic-cli-demo",
            "synthetic": True,
        },
    }
    headers = {
        "Authorization": f"Bearer {config.bearer_token}",
        "X-Idempotency-Key": idempotency_key,
    }

    worker: Any = None
    try:
        async with app.router.lifespan_context(app):
            worker = getattr(app.state, "outbox_worker", None)
            session_factory = getattr(app.state, "session_factory", None)
            audit_service = getattr(app.state, "audit_service", None)
            if worker is None or not worker.is_running:
                raise DemoExecutionError("Background OutboxWorker failed to start during lifespan.")
            if session_factory is None or audit_service is None:
                raise DemoExecutionError("Runtime session factory or audit service is not wired.")

            transport = ASGITransport(app=app)
            async with AsyncClient(
                transport=transport, base_url="http://sentinelvoice.demo"
            ) as client:
                ingest_resp = await client.post("/v1/events", json=payload, headers=headers)
                if ingest_resp.status_code != 202:
                    raise DemoExecutionError(
                        f"Expected HTTP 202 on initial ingestion, got {ingest_resp.status_code}."
                    )
                ingest_body = ingest_resp.json()
                if ingest_body.get("deduplicated") is not False:
                    raise DemoExecutionError(
                        "Initial ingestion unexpectedly reported deduplicated=true."
                    )

                replay_resp = await client.post("/v1/events", json=payload, headers=headers)
                if replay_resp.status_code != 200:
                    raise DemoExecutionError(
                        f"Expected HTTP 200 on idempotent replay, got {replay_resp.status_code}."
                    )
                replay_body = replay_resp.json()
                if replay_body.get("deduplicated") is not True or replay_body.get(
                    "event_id"
                ) != ingest_body.get("event_id"):
                    raise DemoExecutionError(
                        "Idempotent replay did not return matching event_id with deduplicated=true."
                    )

            ingestion_event_id = UUID(str(ingest_body["event_id"]))
            completed_outbox = await wait_for_outbox_completion(
                session_factory=session_factory,
                ingestion_event_id=ingestion_event_id,
                worker=worker,
                timeout_seconds=config.worker_timeout_seconds,
                poll_interval_seconds=poll_interval_seconds,
            )
            if completed_outbox.processed_at is None:
                raise DemoExecutionError("Completed outbox record missing processed_at timestamp.")

            async with session_factory() as session:
                receipt_rows = (
                    (
                        await session.execute(
                            select(OutboxProcessingReceiptORM).where(
                                OutboxProcessingReceiptORM.ingestion_event_id == ingestion_event_id,
                                OutboxProcessingReceiptORM.outbox_event_id == completed_outbox.id,
                            )
                        )
                    )
                    .scalars()
                    .all()
                )
                if len(receipt_rows) != 1:
                    raise DemoExecutionError(
                        f"Expected 1 processing receipt, found {len(receipt_rows)}."
                    )

                conv_row = (
                    await session.execute(
                        select(ConversationORM).where(
                            ConversationORM.conversation_id == conversation_id
                        )
                    )
                ).scalar_one_or_none()
                if conv_row is None:
                    raise DemoExecutionError("Conversation record was not persisted.")
                if (
                    conv_row.current_state != ConversationState.ACTIVE.value
                    or conv_row.state_version != 2
                ):
                    raise DemoExecutionError(
                        "Unexpected conversation state after worker completion: "
                        f"state={conv_row.current_state}, version={conv_row.state_version}."
                    )

                audit_rows = (
                    (
                        await session.execute(
                            select(AuditRecordORM)
                            .where(AuditRecordORM.conversation_id == conversation_id)
                            .order_by(AuditRecordORM.chain_sequence.asc())
                        )
                    )
                    .scalars()
                    .all()
                )
                recorded_types = [row.event_type for row in audit_rows]
                if (
                    AuditEventCategory.INGESTION_ACCEPTED.value not in recorded_types
                    or recorded_types.count(AuditEventCategory.CONVERSATION_STATE_CHANGED.value) < 2
                ):
                    raise DemoExecutionError(
                        "Expected ingestion + start/activation audit records, "
                        f"got {recorded_types}."
                    )

            verification_report = await audit_service.verify_chain()
            if not verification_report.valid or verification_report.checked_records < len(
                audit_rows
            ):
                reason = (
                    verification_report.first_invalid.reason_code.value
                    if verification_report.first_invalid is not None
                    else "UNKNOWN"
                )
                raise DemoExecutionError(f"Audit chain verification failed (reason={reason}).")

        if worker is not None and worker.is_running:
            raise DemoExecutionError("OutboxWorker failed to stop cleanly on lifespan shutdown.")
        if getattr(app.state, "db_engine", None) is not None:
            raise DemoExecutionError("Database engine reference was not disposed on shutdown.")

        elapsed = round(time.perf_counter() - started, 3)
        return DemoResult(
            conversation_id=conversation_id,
            event_id=str(ingestion_event_id),
            outbox_event_id=str(completed_outbox.id),
            redacted_database_url=redact_database_url(config.database_url),
            using_ephemeral_token=config.using_ephemeral_token,
            api_ingestion_passed=True,
            idempotency_replay_passed=True,
            outbox_worker_passed=True,
            processing_receipt_passed=True,
            conversation_state_passed=True,
            audit_persistence_passed=True,
            audit_verification_passed=True,
            outbox_status=completed_outbox.status,
            receipt_count=len(receipt_rows),
            conversation_state=conv_row.current_state,
            conversation_version=conv_row.state_version,
            audit_records_for_conversation=len(audit_rows),
            verified_chain_records=verification_report.checked_records,
            runtime_seconds=elapsed,
            exit_code=0,
        )
    except Exception as exc:
        if isinstance(exc, DemoExecutionError | TimeoutError):
            raise
        safe_msg = sanitize_secrets(str(exc), secrets_to_mask=_secret_substrings(config))
        raise DemoExecutionError(f"Demo failed ({type(exc).__name__}): {safe_msg}") from exc


def format_demo_report(result: DemoResult) -> str:
    """Format concise human-readable verification output without exposing secrets."""
    token_mode = "ephemeral-in-memory" if result.using_ephemeral_token else "configured"
    lines = [
        "=== SentinelVoice End-to-End Demo Summary ===",
        f"Database target: {result.redacted_database_url}",
        f"Bearer auth mode: {token_mode}",
        f"Conversation ID: {result.conversation_id}",
        f"Ingestion Event ID: {result.event_id}",
        f"Outbox Event ID: {result.outbox_event_id}",
        (
            f"API ingestion: {'PASS' if result.api_ingestion_passed else 'FAIL'} "
            "(HTTP 202, deduplicated=false)"
        ),
        (
            f"Idempotency replay: {'PASS' if result.idempotency_replay_passed else 'FAIL'} "
            "(HTTP 200, deduplicated=true)"
        ),
        (
            f"Outbox worker: {'PASS' if result.outbox_worker_passed else 'FAIL'} "
            f"(status={result.outbox_status})"
        ),
        (
            f"Processing receipt: {'PASS' if result.processing_receipt_passed else 'FAIL'} "
            f"(count={result.receipt_count})"
        ),
        (
            f"Conversation state: {'PASS' if result.conversation_state_passed else 'FAIL'} "
            f"(state={result.conversation_state}, state_version={result.conversation_version})"
        ),
        (
            f"Audit persistence: {'PASS' if result.audit_persistence_passed else 'FAIL'} "
            f"(records={result.audit_records_for_conversation})"
        ),
        (
            f"Audit verification: {'PASS' if result.audit_verification_passed else 'FAIL'} "
            f"(valid=true, checked_records={result.verified_chain_records})"
        ),
        f"Total runtime: {result.runtime_seconds:.2f}s",
        f"Exit code: {result.exit_code}",
    ]
    return "\n".join(lines)


def _remaining_budget(deadline: float, *, total_seconds: float, phase: str) -> float:
    """Compute positive remaining time before global deadline or raise phase TimeoutError."""
    remaining = deadline - time.monotonic()
    if remaining <= 0.0:
        raise TimeoutError(
            f"Exceeded {total_seconds:.1f}s execution deadline before phase '{phase}'."
        )
    return remaining


async def _run_migrations_bounded(config: DemoConfig, *, timeout_seconds: float) -> None:
    """Execute Alembic upgrade head in a worker thread under an async timeout bound."""
    await asyncio.wait_for(
        asyncio.to_thread(apply_migrations_sync, config),
        timeout=timeout_seconds,
    )


async def _run_demo_bounded(
    config: DemoConfig,
    *,
    timeout_seconds: float,
) -> DemoResult:
    """Execute run_demo bounded by remaining execution deadline."""
    bounded_worker_timeout = min(config.worker_timeout_seconds, timeout_seconds)
    bounded_config = DemoConfig(
        database_url=config.database_url,
        bearer_token=config.bearer_token,
        using_ephemeral_token=config.using_ephemeral_token,
        env=config.env,
        log_level=config.log_level,
        active_policy_version=config.active_policy_version,
        worker_timeout_seconds=bounded_worker_timeout,
        dotenv_path=config.dotenv_path,
    )
    return await asyncio.wait_for(run_demo(bounded_config), timeout=timeout_seconds)


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint supporting config check, DB probe, migration upgrade, and full demo."""
    parser = argparse.ArgumentParser(description="SentinelVoice reproducible one-command demo.")
    parser.add_argument(
        "--check-config", action="store_true", help="Validate DB configuration only."
    )
    parser.add_argument("--probe-db", action="store_true", help="Check PostgreSQL SELECT 1 probe.")
    parser.add_argument("--migrate", action="store_true", help="Apply Alembic upgrade head.")
    parser.add_argument(
        "--worker-timeout",
        type=float,
        default=20.0,
        help="Maximum seconds to wait for outbox worker completion.",
    )
    parser.add_argument(
        "--timeout-seconds",
        type=float,
        default=180.0,
        help="Global execution deadline in seconds for the invoked demo phase.",
    )
    parser.add_argument(
        "--probe-wait-seconds",
        type=float,
        default=0.0,
        help="Optional wait window in seconds to retry PostgreSQL readiness during --probe-db.",
    )
    args = parser.parse_args(argv)
    if args.timeout_seconds <= 0.0:
        print("CONFIGURATION ERROR: --timeout-seconds must be > 0.", file=sys.stderr)
        print("Exit code: 2", file=sys.stderr)
        return 2
    if args.worker_timeout <= 0.0:
        print("CONFIGURATION ERROR: --worker-timeout must be > 0.", file=sys.stderr)
        print("Exit code: 2", file=sys.stderr)
        return 2
    if args.probe_wait_seconds < 0.0:
        print("CONFIGURATION ERROR: --probe-wait-seconds must be >= 0.", file=sys.stderr)
        print("Exit code: 2", file=sys.stderr)
        return 2

    deadline = time.monotonic() + float(args.timeout_seconds)
    current_phase = "config"

    try:
        config = resolve_demo_config(worker_timeout_seconds=args.worker_timeout)
        if args.check_config:
            print(f"Database config OK: {redact_database_url(config.database_url)}")
            return 0
        if args.probe_db:
            current_phase = "db-probe"
            remaining = _remaining_budget(
                deadline, total_seconds=args.timeout_seconds, phase=current_phase
            )
            effective_wait = min(float(args.probe_wait_seconds), remaining)
            asyncio.run(
                asyncio.wait_for(
                    probe_database(config, wait_seconds=effective_wait),
                    timeout=remaining,
                )
            )
            print(f"PostgreSQL connectivity OK: {redact_database_url(config.database_url)}")
            return 0
        if args.migrate:
            current_phase = "migrate"
            remaining = _remaining_budget(
                deadline, total_seconds=args.timeout_seconds, phase=current_phase
            )
            asyncio.run(_run_migrations_bounded(config, timeout_seconds=remaining))
            print("Alembic migrations verified at head.")
            return 0

        current_phase = "demo-execution"
        remaining = _remaining_budget(
            deadline, total_seconds=args.timeout_seconds, phase=current_phase
        )
        result = asyncio.run(_run_demo_bounded(config, timeout_seconds=remaining))
        print(format_demo_report(result))
        return result.exit_code
    except DemoConfigurationError as exc:
        print(f"CONFIGURATION ERROR: {exc}", file=sys.stderr)
        print("Exit code: 2", file=sys.stderr)
        return 2
    except TimeoutError as exc:
        print(
            f"TIMEOUT ERROR (phase={current_phase}, limit={args.timeout_seconds:.1f}s): {exc}",
            file=sys.stderr,
        )
        print("Exit code: 124", file=sys.stderr)
        return 124
    except Exception as exc:
        print(f"DEMO FAILED (phase={current_phase}): {exc}", file=sys.stderr)
        print("Exit code: 1", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
