"""Verification tests for the R4 Step 2 reproducible performance benchmark harness."""

from __future__ import annotations

import argparse
import asyncio
import importlib.util
import json
import sys
import warnings
from pathlib import Path
from types import ModuleType

import pytest


def _load_run_benchmark_module() -> ModuleType:
    module_path = Path(__file__).with_name("run_benchmark.py")
    spec = importlib.util.spec_from_file_location("sentinelvoice_run_benchmark", module_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


_BENCH = _load_run_benchmark_module()


@pytest.mark.performance
def test_benchmark_redacts_db_credentials_and_guards_non_test_db() -> None:
    """Credential redaction hides passwords and safety guard rejects non-test database names."""
    redacted = _BENCH._redact_db_url(
        "postgresql+asyncpg://svc_user:super_secret_pw@db.example.local:5432/sentinelvoice_test"
    )
    assert "super_secret_pw" not in redacted
    assert "svc_user" not in redacted
    assert redacted == "postgresql+asyncpg://<redacted>@db.example.local:5432/sentinelvoice_test"

    _BENCH._assert_isolated_test_db_url(
        "postgresql+asyncpg://u:p@localhost:5432/sentinelvoice_test"
    )
    _BENCH._assert_isolated_test_db_url("postgresql+asyncpg://u:p@localhost:5432/perf_bench_db")

    with pytest.raises(ValueError, match="Refusing to run destructive benchmark"):
        _BENCH._assert_isolated_test_db_url(
            "postgresql+asyncpg://u:p@localhost:5432/sentinelvoice_prod"
        )

    _BENCH._assert_isolated_test_db_url(
        "postgresql+asyncpg://u:p@localhost:5432/sentinelvoice_prod",
        allow_non_test_db=True,
    )


@pytest.mark.performance
async def test_cpu_benchmark_runners_execute_cleanly_past_500_page_boundary() -> None:
    """CPU pipeline and >500-record paginated verify benchmarks finish with zero errors."""
    pipeline_metrics = await _BENCH._run_cpu_pipeline_benchmark(
        concurrency_levels=(1, 5),
        warmup_ops=5,
        measured_ops_per_level=20,
    )
    assert len(pipeline_metrics) == 2
    assert all(m.error_ops == 0 and m.success_ops == 20 for m in pipeline_metrics)
    assert all(m.warmup_ops == 5 and m.warmup_seconds >= 0.0 for m in pipeline_metrics)

    append_metrics, verify_metrics = await _BENCH._run_cpu_audit_benchmarks(
        concurrency_levels=(1, 5),
        warmup_ops=5,
        measured_ops_per_level=20,
        chain_sizes=(500, 600),
    )
    assert len(append_metrics) == 2
    assert all(m.error_ops == 0 and m.success_ops == 20 for m in append_metrics)
    assert [v.chain_size for v in verify_metrics] == [500, 600]
    assert all(v.valid and v.checked_records == v.chain_size for v in verify_metrics)


@pytest.mark.performance
async def test_postgres_mode_exits_blocked_when_test_db_url_unset(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    """Postgres benchmark mode fails closed cleanly with exit code 2 when DB URL is unset."""
    monkeypatch.delenv("SENTINELVOICE_TEST_DATABASE_URL", raising=False)
    exit_code = await _BENCH._async_main(
        argparse.Namespace(
            mode="postgres",
            concurrency=[1],
            warmup=1,
            requests_per_level=1,
            worker_events=1,
            chain_sizes=[10],
            json_out=str(tmp_path / "out.json"),
            allow_non_test_db=False,
        )
    )
    assert exit_code == 2
    payload = json.loads(capsys.readouterr().out)
    assert "postgres_blocked" in payload
    assert payload["environment"]["test_db_url_configured"] is False


@pytest.mark.performance
async def test_postgres_diagnostic_reporting_sanitizes_errors_and_tracebacks(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    """Postgres errors include exception type, redacted message, and traceback in debug mode."""
    secret_url = "postgresql+asyncpg://bench_user:secret_pass_99@127.0.0.1:5432/sentinelvoice_test"
    monkeypatch.setenv("SENTINELVOICE_TEST_DATABASE_URL", secret_url)

    async def _failing_pg_bench(**kwargs: object) -> dict[str, object]:
        _ = kwargs
        raise RuntimeError(f"Migration failed for {secret_url} with password secret_pass_99")

    monkeypatch.setattr(_BENCH, "_run_postgres_benchmarks", _failing_pg_bench)

    exit_code = await _BENCH._async_main(
        argparse.Namespace(
            mode="postgres",
            concurrency=[1],
            warmup=1,
            requests_per_level=1,
            worker_events=1,
            chain_sizes=[10],
            json_out=str(tmp_path / "out.json"),
            allow_non_test_db=False,
            debug=True,
        )
    )
    assert exit_code == 1
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["postgres_error"]["type"] == "RuntimeError"
    assert "secret_pass_99" not in payload["postgres_error"]["message"]
    assert "bench_user" not in payload["postgres_error"]["message"]
    assert "<redacted>@127.0.0.1:5432/sentinelvoice_test" in payload["postgres_error"]["message"]
    assert "RuntimeError" in payload["postgres_error"]["traceback"]
    assert "secret_pass_99" not in payload["postgres_error"]["traceback"]
    assert "secret_pass_99" not in captured.err
    assert "RuntimeError" in captured.err


@pytest.mark.performance
async def test_alembic_upgrade_via_to_thread_runs_asyncio_run_cleanly() -> None:
    """Running sync asyncio.run wrapper inside asyncio.to_thread avoids loop conflicts."""
    executed = False

    async def _simulated_run_async_migrations() -> None:
        nonlocal executed
        await asyncio.sleep(0)
        executed = True

    def _sync_alembic_entry() -> None:
        asyncio.run(_simulated_run_async_migrations())

    with warnings.catch_warnings(record=True) as recorded:
        warnings.simplefilter("always", RuntimeWarning)
        await asyncio.to_thread(_sync_alembic_entry)

    assert executed is True
    assert not [w for w in recorded if issubclass(w.category, RuntimeWarning)]
