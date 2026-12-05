"""Real PostgreSQL integration tests verifying repeatable end-to-end demo execution."""

from __future__ import annotations

import asyncio
import os
import secrets
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
import pytest_asyncio
from alembic import command
from alembic.config import Config
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from sentinelvoice.config.settings import Settings
from sentinelvoice.demo import (
    DemoConfig,
    apply_migrations_sync,
    format_demo_report,
    probe_database,
    run_demo,
)
from sentinelvoice.persistence.engine import build_async_engine

_REPO_ROOT = Path(__file__).resolve().parents[2]


def _get_isolated_test_db_url() -> str:
    url = os.environ.get("SENTINELVOICE_TEST_DATABASE_URL", "").strip()
    if not url:
        pytest.skip(
            "PostgreSQL demo integration tests skipped: SENTINELVOICE_TEST_DATABASE_URL is not set."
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
async def pg_isolated_demo_url() -> AsyncIterator[str]:
    """Verify PostgreSQL connectivity on isolated test DB and reset cleanly at head."""
    db_url = _get_isolated_test_db_url()
    settings = Settings(_env_file=None, env="test", database_url=db_url)
    check_engine: AsyncEngine = build_async_engine(settings)

    try:
        async with check_engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
    except Exception as exc:  # pragma: no cover - environment gate
        pytest.skip(f"PostgreSQL instance unreachable: {type(exc).__name__}")
    finally:
        await check_engine.dispose()

    await asyncio.to_thread(_run_alembic, db_url, "downgrade", "base")
    await asyncio.to_thread(_run_alembic, db_url, "upgrade", "head")
    yield db_url


@pytest.mark.integration
@pytest.mark.postgres
async def test_postgres_demo_probe_migrate_and_repeatable_runs(
    pg_isolated_demo_url: str,
) -> None:
    """Real FastAPI lifespan demo runs cleanly twice without wiping prior records."""
    ephemeral_token = secrets.token_urlsafe(24)
    config = DemoConfig(
        database_url=pg_isolated_demo_url,
        bearer_token=ephemeral_token,
        using_ephemeral_token=True,
        env="test",
        log_level="WARNING",
        active_policy_version="v1.0.0",
        worker_timeout_seconds=15.0,
        dotenv_path=None,
    )

    await probe_database(config)
    await asyncio.to_thread(apply_migrations_sync, config)

    first = await run_demo(config, poll_interval_seconds=0.05)
    second = await run_demo(config, poll_interval_seconds=0.05)

    assert first.exit_code == 0
    assert second.exit_code == 0
    assert first.conversation_id != second.conversation_id
    assert first.event_id != second.event_id
    assert first.outbox_status == "completed"
    assert second.outbox_status == "completed"
    assert first.receipt_count == 1
    assert second.receipt_count == 1
    assert first.conversation_state == "active" and first.conversation_version == 2
    assert second.conversation_state == "active" and second.conversation_version == 2
    assert first.audit_records_for_conversation >= 3
    assert second.audit_records_for_conversation >= 3
    assert second.verified_chain_records >= first.verified_chain_records + 3

    rendered = format_demo_report(second)
    assert ephemeral_token not in rendered
    assert "Audit verification: PASS" in rendered
