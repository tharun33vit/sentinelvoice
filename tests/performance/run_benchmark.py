"""Reproducible performance benchmark suite for SentinelVoice (R4 Step 2).

Supports two execution modes:
- ``--mode cpu-only``: In-process deterministic normalization, policy/invariant evaluation,
  audit sanitization/canonicalization, and paginated hash-chain verification + memory usage.
- ``--mode postgres`` / ``--mode all``: Live PostgreSQL + FastAPI/OutboxWorker throughput,
  latency, audit append/verification, and concurrency contention benchmarks using an isolated
  ``SENTINELVOICE_TEST_DATABASE_URL`` database.
"""

from __future__ import annotations

import argparse
import asyncio
import ctypes
import hmac
import json
import math
import os
import platform
import re
import secrets
import sys
import time
import traceback
import tracemalloc
from collections.abc import Awaitable, Callable
from ctypes import wintypes
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, ClassVar
from urllib.parse import urlsplit, urlunsplit
from uuid import UUID, uuid4

from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncEngine

from sentinelvoice.audit.hash_chain import GENESIS_HASH, compute_audit_record_hash
from sentinelvoice.audit.models import (
    AuditActorType,
    AuditChainHeadState,
    AuditEntryInput,
    AuditEventCategory,
    AuditWriteResult,
    DurableAuditRecord,
)
from sentinelvoice.audit.service import AuditTrailService
from sentinelvoice.config.settings import Settings
from sentinelvoice.domain.errors import AuditConflictError, StateVersionConflictError
from sentinelvoice.domain.models import EventType, OutboxStatus, SpeakerRole
from sentinelvoice.ingestion.interfaces import RawConversationPayload, RawTurnInput
from sentinelvoice.invariant_engine.models import (
    ConversationAggregate,
    ConversationState,
    TrustedSignalSource,
    TrustedStateSignals,
)
from sentinelvoice.invariant_engine.validators import ConversationInvariantValidator
from sentinelvoice.main import create_app
from sentinelvoice.normalization.normalizer import DeterministicEventNormalizer
from sentinelvoice.persistence.engine import build_async_engine, build_session_factory
from sentinelvoice.persistence.models import OutboxEventORM
from sentinelvoice.persistence.repositories import (
    PostgresAuditRepository,
    PostgresConversationRepository,
)
from sentinelvoice.persistence.uow import PostgresUnitOfWork
from sentinelvoice.policy_engine.default_policies import build_default_policy_registry
from sentinelvoice.policy_engine.evaluator import DeterministicSafetyPolicyEvaluator
from sentinelvoice.policy_engine.models import (
    ActionCategory,
    AgentAction,
    PolicyEvaluationContext,
    PolicyVersion,
)
from sentinelvoice.processing.worker import OutboxWorker, OutboxWorkerConfig

_REPO_ROOT = Path(__file__).resolve().parents[2]


@dataclass(frozen=True, slots=True)
class LatencyMetrics:
    """Summary latency and throughput metrics computed from measured samples."""

    name: str
    concurrency: int
    total_ops: int
    success_ops: int
    error_ops: int
    warmup_ops: int
    warmup_seconds: float
    wall_seconds: float
    throughput_ops_per_sec: float
    p50_ms: float
    p95_ms: float
    p99_ms: float
    mean_ms: float
    max_ms: float
    peak_traced_kib: float
    rss_after_mib: float | None


@dataclass(frozen=True, slots=True)
class VerifyChainMetric:
    """Audit chain verification timing and memory scaling measurement."""

    backend: str
    chain_size: int
    checked_records: int
    valid: bool
    warmup_ops: int
    warmup_seconds: float
    duration_ms: float
    records_per_sec: float
    peak_traced_kib: float
    rss_after_mib: float | None


def _get_process_rss_mib() -> float | None:
    """Return current process Resident Set Size / Working Set in MiB when supported."""
    if sys.platform == "win32":
        try:

            class _ProcessMemoryCounters(ctypes.Structure):
                _fields_: ClassVar[list[tuple[str, Any]]] = [
                    ("cb", wintypes.DWORD),
                    ("PageFaultCount", wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            counters = _ProcessMemoryCounters()
            counters.cb = ctypes.sizeof(counters)
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.GetCurrentProcess.restype = wintypes.HANDLE
            kernel32.K32GetProcessMemoryInfo.argtypes = [
                wintypes.HANDLE,
                ctypes.POINTER(_ProcessMemoryCounters),
                wintypes.DWORD,
            ]
            kernel32.K32GetProcessMemoryInfo.restype = wintypes.BOOL
            proc = kernel32.GetCurrentProcess()
            if kernel32.K32GetProcessMemoryInfo(proc, ctypes.byref(counters), counters.cb):
                return round(counters.WorkingSetSize / (1024.0 * 1024.0), 2)
        except OSError:
            return None
        return None
    try:
        import resource

        rss_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return round(rss_kb / 1024.0, 2)
    except (ImportError, OSError):
        return None


def _assert_isolated_test_db_url(raw_url: str, *, allow_non_test_db: bool = False) -> None:
    """Refuse destructive table truncation unless URL clearly targets a test/bench database."""
    if allow_non_test_db:
        return
    parsed = urlsplit(raw_url)
    db_name = parsed.path.lstrip("/").lower()
    if "test" not in db_name and "bench" not in db_name:
        raise ValueError(
            f"Refusing to run destructive benchmark resets against non-test database '{db_name}'. "
            "Use a database whose name includes 'test' or 'bench', or pass --allow-non-test-db."
        )


def _redact_db_url(raw_url: str) -> str:
    """Mask user credentials inside PostgreSQL connection URLs before output."""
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


_CREDENTIAL_URL_RE = re.compile(r"([a-zA-Z0-9_+.-]+://)([^\s/@:]+:[^\s/@]+)@")


def _sanitize_diagnostic_text(text_value: str, *, db_url: str = "") -> str:
    """Scrub URLs and credentials from error messages and tracebacks before output."""
    sanitized = _CREDENTIAL_URL_RE.sub(r"\1<redacted>@", text_value)
    if db_url:
        parsed = urlsplit(db_url)
        for secret_part in (parsed.password, parsed.username):
            if secret_part and len(secret_part) >= 3:
                sanitized = sanitized.replace(secret_part, "<redacted>")
    return sanitized


def _percentile(sorted_values: list[float], pct: float) -> float:
    """Compute linear-interpolated percentile from an already sorted float sequence."""
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return sorted_values[0]
    rank = (pct / 100.0) * (len(sorted_values) - 1)
    lower = int(math.floor(rank))
    upper = int(math.ceil(rank))
    if lower == upper:
        return sorted_values[lower]
    fraction = rank - lower
    return sorted_values[lower] + (sorted_values[upper] - sorted_values[lower]) * fraction


def _summarize_latencies(
    *,
    name: str,
    concurrency: int,
    latencies_ms: list[float],
    success_ops: int,
    error_ops: int,
    warmup_ops: int,
    warmup_seconds: float,
    wall_seconds: float,
    peak_traced_kib: float,
    rss_after_mib: float | None,
) -> LatencyMetrics:
    ordered = sorted(latencies_ms)
    total_ops = success_ops + error_ops
    throughput = total_ops / wall_seconds if wall_seconds > 0 else 0.0
    mean_ms = sum(ordered) / len(ordered) if ordered else 0.0
    return LatencyMetrics(
        name=name,
        concurrency=concurrency,
        total_ops=total_ops,
        success_ops=success_ops,
        error_ops=error_ops,
        warmup_ops=warmup_ops,
        warmup_seconds=round(warmup_seconds, 4),
        wall_seconds=round(wall_seconds, 4),
        throughput_ops_per_sec=round(throughput, 2),
        p50_ms=round(_percentile(ordered, 50.0), 3),
        p95_ms=round(_percentile(ordered, 95.0), 3),
        p99_ms=round(_percentile(ordered, 99.0), 3),
        mean_ms=round(mean_ms, 3),
        max_ms=round(ordered[-1] if ordered else 0.0, 3),
        peak_traced_kib=round(peak_traced_kib, 2),
        rss_after_mib=rss_after_mib,
    )


async def _run_concurrent_ops(
    *,
    name: str,
    concurrency: int,
    total_ops: int,
    warmup_ops: int,
    warmup_seconds: float,
    op: Callable[[int], Awaitable[None]],
) -> LatencyMetrics:
    """Execute `total_ops` async operations under bounded concurrency and measure latency/memory."""
    sem = asyncio.Semaphore(concurrency)
    latencies_ms: list[float] = []
    errors = 0

    async def _worker(op_idx: int) -> None:
        nonlocal errors
        async with sem:
            t0 = time.perf_counter()
            try:
                await op(op_idx)
            except Exception:
                errors += 1
            else:
                latencies_ms.append((time.perf_counter() - t0) * 1000.0)

    tracemalloc.start()
    try:
        wall_start = time.perf_counter()
        await asyncio.gather(*(_worker(idx) for idx in range(total_ops)))
        wall_elapsed = time.perf_counter() - wall_start
        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        if tracemalloc.is_tracing():
            tracemalloc.stop()

    return _summarize_latencies(
        name=name,
        concurrency=concurrency,
        latencies_ms=latencies_ms,
        success_ops=len(latencies_ms),
        error_ops=errors,
        warmup_ops=warmup_ops,
        warmup_seconds=warmup_seconds,
        wall_seconds=wall_elapsed,
        peak_traced_kib=peak_bytes / 1024.0,
        rss_after_mib=_get_process_rss_mib(),
    )


def _synthetic_raw_payload(
    *,
    source_system: str,
    conversation_id: str,
    turn_index: int,
    event_type: EventType,
) -> RawConversationPayload:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC) + timedelta(seconds=turn_index)
    return RawConversationPayload(
        source_system=source_system,
        conversation_id=conversation_id,
        agent_id="voice-agent-bench-01",
        event_type=event_type,
        occurred_at=now,
        turns=(
            RawTurnInput(
                turn_index=turn_index,
                speaker=SpeakerRole.CALLER if turn_index % 2 == 0 else SpeakerRole.AGENT,
                text=(
                    "Caller identity verified for balance inquiry on synthetic bench conversation "
                    f"{conversation_id} turn {turn_index}."
                ),
                timestamp_utc=now,
            ),
        ),
        metadata={"channel": "voice-benchmark", "turn": turn_index},
    )


def _synthetic_raw_dict(
    *,
    source_system: str,
    conversation_id: str,
    turn_index: int,
    event_type: EventType,
) -> dict[str, Any]:
    return _synthetic_raw_payload(
        source_system=source_system,
        conversation_id=conversation_id,
        turn_index=turn_index,
        event_type=event_type,
    ).model_dump(mode="json")


class _InMemoryAuditRepo:
    """In-memory repository double for CPU-only audit append & paginated verify benchmarks."""

    def __init__(self) -> None:
        self.records: list[DurableAuditRecord] = []
        self.by_idem: dict[str, DurableAuditRecord] = {}
        self.head_sequence: int = 0
        self.head_hash: str = GENESIS_HASH

    async def append_audit_record(
        self,
        *,
        audit_id: UUID,
        event_id: UUID,
        conversation_id: str | None,
        ingestion_event_id: UUID | None,
        outbox_event_id: UUID | None,
        event_type: AuditEventCategory,
        actor_type: AuditActorType,
        actor_reference: str,
        action_category: str | None,
        decision_outcome: str | None,
        policy_version: str | None,
        policy_set_digest: str | None,
        reason_code: str,
        structured_evidence: dict[str, Any],
        occurred_at: datetime,
        recorded_at: datetime,
        correlation_id: str,
        idempotency_key: str,
        canonical_payload_digest: str,
        session: object | None = None,
    ) -> AuditWriteResult:
        _ = session
        existing = self.by_idem.get(idempotency_key)
        if existing is not None:
            if not hmac.compare_digest(existing.canonical_payload_digest, canonical_payload_digest):
                raise AuditConflictError()
            return AuditWriteResult(record=existing, deduplicated=True)

        next_seq = self.head_sequence + 1
        previous_hash = self.head_hash
        record_hash = compute_audit_record_hash(
            audit_id=audit_id,
            chain_sequence=next_seq,
            recorded_at=recorded_at,
            canonical_payload_digest=canonical_payload_digest,
            previous_hash=previous_hash,
        )
        record = DurableAuditRecord(
            audit_id=audit_id,
            chain_sequence=next_seq,
            event_id=event_id,
            conversation_id=conversation_id,
            ingestion_event_id=ingestion_event_id,
            outbox_event_id=outbox_event_id,
            event_type=event_type,
            actor_type=actor_type,
            actor_reference=actor_reference,
            action_category=action_category,
            decision_outcome=decision_outcome,
            policy_version=policy_version,
            policy_set_digest=policy_set_digest,
            reason_code=reason_code,
            structured_evidence=dict(structured_evidence),
            occurred_at=occurred_at,
            recorded_at=recorded_at,
            correlation_id=correlation_id,
            idempotency_key=idempotency_key,
            canonical_payload_digest=canonical_payload_digest,
            previous_hash=previous_hash,
            record_hash=record_hash,
        )
        self.records.append(record)
        self.by_idem[idempotency_key] = record
        self.head_sequence = next_seq
        self.head_hash = record_hash
        return AuditWriteResult(record=record, deduplicated=False)

    async def get_by_idempotency_key(self, idempotency_key: str) -> DurableAuditRecord | None:
        return self.by_idem.get(idempotency_key)

    async def list_by_conversation_id(self, conversation_id: str) -> tuple[DurableAuditRecord, ...]:
        return tuple(r for r in self.records if r.conversation_id == conversation_id)

    async def list_by_correlation_id(self, correlation_id: str) -> tuple[DurableAuditRecord, ...]:
        return tuple(r for r in self.records if r.correlation_id == correlation_id)

    async def list_chain_records(
        self,
        *,
        from_sequence: int | None = None,
        limit: int | None = None,
    ) -> tuple[DurableAuditRecord, ...]:
        start_idx = 0 if from_sequence is None else max(0, from_sequence - 1)
        if limit is None:
            return tuple(self.records[start_idx:])
        return tuple(self.records[start_idx : start_idx + limit])

    async def get_record_hash_by_sequence(self, chain_sequence: int) -> str | None:
        idx = chain_sequence - 1
        if 0 <= idx < len(self.records):
            return self.records[idx].record_hash
        return None

    async def get_chain_head(self) -> AuditChainHeadState:
        return AuditChainHeadState(
            chain_id="global",
            head_sequence=self.head_sequence,
            head_hash=self.head_hash,
        )


async def _run_cpu_pipeline_benchmark(
    *,
    concurrency_levels: tuple[int, ...],
    warmup_ops: int,
    measured_ops_per_level: int,
) -> list[LatencyMetrics]:
    """Benchmark normalizer + policy engine + invariant validator CPU latency."""
    normalizer = DeterministicEventNormalizer()
    registry = build_default_policy_registry("v1.0.0")
    evaluator = DeterministicSafetyPolicyEvaluator(registry)
    validator = ConversationInvariantValidator()
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)

    async def _execute_one(idx: int) -> None:
        conv_id = f"bench-cpu-{idx}"
        raw = _synthetic_raw_payload(
            source_system="cpu-bench",
            conversation_id=conv_id,
            turn_index=0,
            event_type=EventType.CONVERSATION_TURN,
        )
        digest = normalizer.compute_canonical_digest(raw)
        normalized = normalizer.normalize(
            event_id=uuid4(),
            idempotency_key=f"cpu-idem-{idx}",
            payload_digest=digest,
            received_at_utc=now,
            raw=raw,
        )
        aggregate = ConversationAggregate(
            conversation_id=conv_id,
            agent_id="voice-agent-bench-01",
            current_state=ConversationState.ACTIVE,
            state_version=2,
            last_processed_turn_index=None,
            caller_verified=True,
            disclosure_provided=True,
            explicit_confirmation=False,
            escalation_requested=False,
            created_at=now,
            updated_at=now,
        )
        action = AgentAction(
            action_id=f"act-{idx}",
            category=ActionCategory.INFORMATIONAL_QUERY,
            target_resource="account_balance",
        )
        context = PolicyEvaluationContext(
            conversation_id=conv_id,
            agent_id="voice-agent-bench-01",
            caller_verified=True,
            disclosure_provided=True,
            explicit_confirmation=False,
            escalation_requested=False,
            policy_version=PolicyVersion(value="v1.0.0"),
        )
        decision = evaluator.evaluate_action(action, context)
        if decision.explanation.evaluation_status.value == "FAILED_CLOSED":
            raise RuntimeError("Unexpected fail-closed decision in synthetic benchmark")
        _ = validator.validate(
            aggregate=aggregate,
            target_state=ConversationState.ACTIVE,
            expected_state_version=2,
            incoming_turn_indices=tuple(turn.turn_index for turn in normalized.turns),
            trusted_signals=TrustedStateSignals(
                signal_source=TrustedSignalSource.TRUSTED_PLATFORM_EVENT
            ),
            agent_action=action,
        )

    warmup_start = time.perf_counter()
    for i in range(warmup_ops):
        await _execute_one(i)
    warmup_elapsed = time.perf_counter() - warmup_start

    return [
        await _run_concurrent_ops(
            name="cpu_normalize_policy_invariant",
            concurrency=conc,
            total_ops=measured_ops_per_level,
            warmup_ops=warmup_ops,
            warmup_seconds=warmup_elapsed,
            op=_execute_one,
        )
        for conc in concurrency_levels
    ]


async def _run_cpu_audit_benchmarks(
    *,
    concurrency_levels: tuple[int, ...],
    warmup_ops: int,
    measured_ops_per_level: int,
    chain_sizes: tuple[int, ...],
) -> tuple[list[LatencyMetrics], list[VerifyChainMetric]]:
    """Benchmark in-memory AuditTrailService append + paginated verify_chain scaling."""
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)

    def _build_entry(idx: int) -> AuditEntryInput:
        return AuditEntryInput(
            event_id=uuid4(),
            conversation_id=f"bench-audit-{idx}",
            event_type=AuditEventCategory.ACTION_ALLOWED,
            actor_type=AuditActorType.POLICY_ENGINE,
            actor_reference="voice-agent-bench-01",
            action_category="informational_query",
            decision_outcome="allow",
            policy_version="v1.0.0",
            policy_set_digest="a" * 64,
            reason_code="POLICY_ALLOW_BAL",
            structured_evidence={
                "rule_id": "ALLOW-INFO-01",
                "turn_index": idx % 10,
                "secret_token": "never-persist",
            },
            occurred_at=now + timedelta(milliseconds=idx),
            correlation_id=f"corr-audit-{idx}",
            idempotency_key=f"audit-cpu-idem-{idx}",
        )

    warm_service = AuditTrailService(
        repository=_InMemoryAuditRepo(),  # type: ignore[arg-type]
        clock=lambda: now,
    )
    warm_start = time.perf_counter()
    for idx in range(warmup_ops):
        await warm_service.record_event(_build_entry(idx))
    append_warmup_elapsed = time.perf_counter() - warm_start

    append_results: list[LatencyMetrics] = []
    for conc in concurrency_levels:
        repo = _InMemoryAuditRepo()
        service = AuditTrailService(repository=repo, clock=lambda: now)  # type: ignore[arg-type]

        async def _append_op(idx: int, svc: AuditTrailService = service) -> None:
            await svc.record_event(_build_entry(idx))

        append_results.append(
            await _run_concurrent_ops(
                name="cpu_audit_sanitize_hash_append",
                concurrency=conc,
                total_ops=measured_ops_per_level,
                warmup_ops=warmup_ops,
                warmup_seconds=append_warmup_elapsed,
                op=_append_op,
            )
        )

    verify_results: list[VerifyChainMetric] = []
    max_size = max(chain_sizes)
    verify_repo = _InMemoryAuditRepo()
    verify_service = AuditTrailService(repository=verify_repo, clock=lambda: now)  # type: ignore[arg-type]
    for idx in range(max_size):
        await verify_service.record_event(_build_entry(idx))

    verify_warm_count = min(50, max_size)
    verify_warm_start = time.perf_counter()
    await verify_service.verify_chain(from_sequence=1, limit=verify_warm_count)
    verify_warm_elapsed = time.perf_counter() - verify_warm_start

    for size in chain_sizes:
        tracemalloc.start()
        try:
            t0 = time.perf_counter()
            report = await verify_service.verify_chain(
                from_sequence=1,
                limit=None if size == max_size else size,
            )
            elapsed_s = time.perf_counter() - t0
            _, peak_bytes = tracemalloc.get_traced_memory()
        finally:
            if tracemalloc.is_tracing():
                tracemalloc.stop()
        verify_results.append(
            VerifyChainMetric(
                backend="in_memory_cpu",
                chain_size=size,
                checked_records=report.checked_records,
                valid=report.valid,
                warmup_ops=verify_warm_count,
                warmup_seconds=round(verify_warm_elapsed, 4),
                duration_ms=round(elapsed_s * 1000.0, 3),
                records_per_sec=round(
                    report.checked_records / elapsed_s if elapsed_s > 0 else 0.0,
                    2,
                ),
                peak_traced_kib=round(peak_bytes / 1024.0, 2),
                rss_after_mib=_get_process_rss_mib(),
            )
        )

    return append_results, verify_results


async def _reset_benchmark_tables(engine: AsyncEngine) -> None:
    """Truncate transactional tables inside the dedicated benchmark/test PostgreSQL database."""
    async with engine.begin() as conn:
        await conn.execute(
            text(
                "TRUNCATE TABLE "
                "audit_records, "
                "outbox_processing_receipts, "
                "conversation_state_transitions, "
                "conversations, "
                "outbox_events, "
                "ingestion_events "
                "RESTART IDENTITY CASCADE"
            )
        )
        await conn.execute(
            text(
                "UPDATE audit_chain_head "
                "SET head_sequence = 0, head_hash = repeat('0', 64), updated_at = now() "
                "WHERE chain_id = 'global'"
            )
        )


def _run_alembic_upgrade(db_url: str) -> None:
    from alembic import command
    from alembic.config import Config

    cfg = Config(str(_REPO_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(_REPO_ROOT / "alembic"))
    cfg.cmd_opts = type("CmdOpts", (), {"x": [f"db_url={db_url}"]})()
    command.upgrade(cfg, "head")


async def _post_bench_event(
    *,
    client: AsyncClient,
    token: str,
    source_system: str,
    conversation_id: str,
    idem_key: str,
) -> None:
    payload = _synthetic_raw_dict(
        source_system=source_system,
        conversation_id=conversation_id,
        turn_index=0,
        event_type=EventType.CONVERSATION_STARTED,
    )
    resp = await client.post(
        "/v1/events",
        json=payload,
        headers={
            "Authorization": f"Bearer {token}",
            "X-Idempotency-Key": idem_key,
        },
    )
    if resp.status_code not in (200, 202):
        raise RuntimeError(f"POST /v1/events returned unexpected HTTP {resp.status_code}")


async def _run_postgres_benchmarks(
    *,
    db_url: str,
    allow_non_test_db: bool,
    concurrency_levels: tuple[int, ...],
    warmup_ops: int,
    requests_per_level: int,
    worker_events: int,
    chain_sizes: tuple[int, ...],
) -> dict[str, Any]:
    """Execute live PostgreSQL API, worker, audit, verify, and contention benchmarks."""
    _assert_isolated_test_db_url(db_url, allow_non_test_db=allow_non_test_db)
    engine = build_async_engine(Settings(_env_file=None, env="test", database_url=db_url))
    session_factory = build_session_factory(engine)
    ephemeral_token = secrets.token_urlsafe(24)

    try:
        async with engine.connect() as conn:
            pg_version = str(await conn.scalar(text("SELECT version()")))

        await asyncio.to_thread(_run_alembic_upgrade, db_url)
        await _reset_benchmark_tables(engine)

        # 1. Ingestion API throughput & latency (POST /v1/events) with worker disabled
        api_results: list[LatencyMetrics] = []
        api_settings = Settings(
            _env_file=None,
            env="test",
            log_level="WARNING",
            database_url=db_url,
            api_auth_enabled=True,
            api_bearer_token=SecretStr(ephemeral_token),
            outbox_worker_enabled=False,
        )
        app = create_app(settings=api_settings)
        async with app.router.lifespan_context(app):
            transport = ASGITransport(app=app)
            async with AsyncClient(transport=transport, base_url="http://bench.local") as client:
                api_warm_start = time.perf_counter()
                for w in range(warmup_ops):
                    await _post_bench_event(
                        client=client,
                        token=ephemeral_token,
                        source_system="pg-api-warm",
                        conversation_id=f"bench-api-warm-{w}",
                        idem_key=f"warm-{w}-{uuid4().hex[:8]}",
                    )
                api_warm_elapsed = time.perf_counter() - api_warm_start

                for conc in concurrency_levels:
                    await _reset_benchmark_tables(engine)

                    async def _post_api(
                        idx: int,
                        c: int = conc,
                        cli: AsyncClient = client,
                    ) -> None:
                        await _post_bench_event(
                            client=cli,
                            token=ephemeral_token,
                            source_system="pg-api-bench",
                            conversation_id=f"bench-api-c{c}-{idx}",
                            idem_key=f"api-c{c}-{idx}-{uuid4().hex[:8]}",
                        )

                    api_results.append(
                        await _run_concurrent_ops(
                            name="pg_ingestion_api_post_events",
                            concurrency=conc,
                            total_ops=requests_per_level,
                            warmup_ops=warmup_ops,
                            warmup_seconds=api_warm_elapsed,
                            op=_post_api,
                        )
                    )

        # 2. OutboxWorker drain throughput across worker concurrency levels
        worker_results: list[LatencyMetrics] = []
        worker_run_configs: list[tuple[str, int, float]] = [
            *(("pg_outbox_worker_tuned_poll", c, 0.01) for c in concurrency_levels),
            ("pg_outbox_worker_default_poll_8", 8, 0.5),
        ]
        for label, worker_conc, poll_interval in worker_run_configs:
            await _reset_benchmark_tables(engine)
            seed_settings = Settings(
                _env_file=None,
                env="test",
                log_level="WARNING",
                database_url=db_url,
                api_auth_enabled=True,
                api_bearer_token=SecretStr(ephemeral_token),
                outbox_worker_enabled=False,
            )
            seed_app = create_app(settings=seed_settings)
            async with seed_app.router.lifespan_context(seed_app):
                transport = ASGITransport(app=seed_app)
                async with AsyncClient(
                    transport=transport, base_url="http://bench.local"
                ) as client:
                    for i in range(worker_events):
                        await _post_bench_event(
                            client=client,
                            token=ephemeral_token,
                            source_system="pg-worker-bench",
                            conversation_id=f"bench-wrk-{worker_conc}-{i}",
                            idem_key=f"wrk-seed-{i}-{uuid4().hex[:8]}",
                        )

            wrk_settings = Settings(
                _env_file=None,
                env="test",
                log_level="WARNING",
                database_url=db_url,
                api_auth_enabled=True,
                api_bearer_token=SecretStr(ephemeral_token),
                worker_concurrency=worker_conc,
                outbox_batch_size=max(10, worker_conc),
                outbox_poll_interval_seconds=poll_interval,
                outbox_worker_enabled=False,
            )
            wrk_app = create_app(settings=wrk_settings)
            async with wrk_app.router.lifespan_context(wrk_app):
                container = wrk_app.state.runtime_container
                original_handle = container.outbox_handler.handle
                handler_latencies_ms: list[float] = []
                handler_errors = 0

                class _TimedHandler:
                    def __init__(
                        self,
                        target: Any,
                        samples: list[float],
                    ) -> None:
                        self._target = target
                        self._samples = samples
                        self.error_count = 0

                    async def handle(self, event: Any) -> None:
                        t0 = time.perf_counter()
                        try:
                            await self._target(event)
                        except Exception:
                            self.error_count += 1
                            raise
                        else:
                            self._samples.append((time.perf_counter() - t0) * 1000.0)

                timed_handler = _TimedHandler(original_handle, handler_latencies_ms)
                worker = OutboxWorker(
                    outbox_repository=container.outbox_repository,
                    handler=timed_handler,
                    config=OutboxWorkerConfig.from_settings(wrk_settings),
                    metrics=container.metrics,
                    audit_service=container.audit_service,
                )

                tracemalloc.start()
                try:
                    drain_start = time.perf_counter()
                    await worker.start()
                    try:
                        while True:
                            if worker.fatal_error is not None:
                                raise RuntimeError(
                                    "OutboxWorker failed fatally during drain: "
                                    f"{worker.fatal_error}"
                                )
                            async with session_factory() as session:
                                pending_count = int(
                                    (
                                        await session.execute(
                                            select(func.count(OutboxEventORM.id)).where(
                                                OutboxEventORM.status.in_(
                                                    [
                                                        OutboxStatus.PENDING.value,
                                                        OutboxStatus.PROCESSING.value,
                                                        OutboxStatus.RETRYING.value,
                                                    ]
                                                )
                                            )
                                        )
                                    ).scalar_one()
                                )
                            if pending_count == 0:
                                break
                            if time.perf_counter() - drain_start > 120.0:
                                raise TimeoutError("Timed out draining outbox backlog")
                            await asyncio.sleep(0.02)
                    finally:
                        await worker.stop(timeout_seconds=10.0)
                    drain_wall = time.perf_counter() - drain_start
                    _, peak_bytes = tracemalloc.get_traced_memory()
                finally:
                    if tracemalloc.is_tracing():
                        tracemalloc.stop()
                handler_errors = timed_handler.error_count

                worker_results.append(
                    _summarize_latencies(
                        name=label,
                        concurrency=worker_conc,
                        latencies_ms=handler_latencies_ms,
                        success_ops=len(handler_latencies_ms),
                        error_ops=handler_errors,
                        warmup_ops=0,
                        warmup_seconds=0.0,
                        wall_seconds=drain_wall,
                        peak_traced_kib=peak_bytes / 1024.0,
                        rss_after_mib=_get_process_rss_mib(),
                    )
                )

        # 3. Direct PostgreSQL Audit Append & Paginated Verify Duration
        audit_append_results: list[LatencyMetrics] = []
        audit_verify_results: list[VerifyChainMetric] = []
        uow = PostgresUnitOfWork(session_factory)
        audit_repo = PostgresAuditRepository(session_factory)
        audit_service = AuditTrailService(repository=audit_repo)
        now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)

        for conc in concurrency_levels:
            await _reset_benchmark_tables(engine)

            async def _append_pg_audit(idx: int, c: int = conc) -> None:
                entry = AuditEntryInput(
                    event_id=uuid4(),
                    conversation_id=f"bench-pg-audit-{idx}",
                    event_type=AuditEventCategory.ACTION_ALLOWED,
                    actor_type=AuditActorType.AUDIT_SYSTEM,
                    actor_reference="bench-audit",
                    action_category="read_only",
                    decision_outcome="allow",
                    policy_version="v1.0.0",
                    policy_set_digest="a" * 64,
                    reason_code="PG_BENCH",
                    structured_evidence={"seq_hint": idx},
                    occurred_at=now + timedelta(milliseconds=idx),
                    correlation_id=f"corr-pg-{idx}",
                    idempotency_key=f"pg-audit-c{c}-{idx}-{uuid4().hex[:8]}",
                )
                async with uow.transaction() as session:
                    await audit_service.record_event(entry, session=session)

            audit_append_results.append(
                await _run_concurrent_ops(
                    name="pg_audit_append_with_head_lock",
                    concurrency=conc,
                    total_ops=requests_per_level,
                    warmup_ops=0,
                    warmup_seconds=0.0,
                    op=_append_pg_audit,
                )
            )

        await _reset_benchmark_tables(engine)
        max_pg_chain = max(chain_sizes)
        for i in range(max_pg_chain):
            async with uow.transaction() as session:
                await audit_service.record_event(
                    AuditEntryInput(
                        event_id=uuid4(),
                        conversation_id=f"bench-verify-{i // 5}",
                        event_type=AuditEventCategory.ACTION_ALLOWED,
                        actor_type=AuditActorType.AUDIT_SYSTEM,
                        actor_reference="bench-verify",
                        action_category="read_only",
                        decision_outcome="allow",
                        policy_version="v1.0.0",
                        policy_set_digest="a" * 64,
                        reason_code="PG_VERIFY_SEED",
                        structured_evidence={"i": i},
                        occurred_at=now + timedelta(milliseconds=i),
                        correlation_id=f"corr-verify-{i}",
                        idempotency_key=f"pg-verify-seed-{i}",
                    ),
                    session=session,
                )
        for size in chain_sizes:
            tracemalloc.start()
            try:
                t0 = time.perf_counter()
                report = await audit_service.verify_chain(
                    from_sequence=1,
                    limit=None if size == max_pg_chain else size,
                )
                elapsed_s = time.perf_counter() - t0
                _, peak_bytes = tracemalloc.get_traced_memory()
            finally:
                if tracemalloc.is_tracing():
                    tracemalloc.stop()
            audit_verify_results.append(
                VerifyChainMetric(
                    backend="postgresql",
                    chain_size=size,
                    checked_records=report.checked_records,
                    valid=report.valid,
                    warmup_ops=0,
                    warmup_seconds=0.0,
                    duration_ms=round(elapsed_s * 1000.0, 3),
                    records_per_sec=round(
                        report.checked_records / elapsed_s if elapsed_s > 0 else 0.0,
                        2,
                    ),
                    peak_traced_kib=round(peak_bytes / 1024.0, 2),
                    rss_after_mib=_get_process_rss_mib(),
                )
            )

        # 4. Concurrent DB Contention: Live Ingestion + Active OutboxWorker + CAS conflict probe
        contention_results: list[LatencyMetrics] = []
        for conc in concurrency_levels:
            await _reset_benchmark_tables(engine)
            mixed_settings = Settings(
                _env_file=None,
                env="test",
                log_level="WARNING",
                database_url=db_url,
                api_auth_enabled=True,
                api_bearer_token=SecretStr(ephemeral_token),
                worker_concurrency=8,
                outbox_batch_size=10,
                outbox_poll_interval_seconds=0.02,
                outbox_worker_enabled=True,
            )
            mixed_app = create_app(settings=mixed_settings)
            async with mixed_app.router.lifespan_context(mixed_app):
                transport = ASGITransport(app=mixed_app)
                async with AsyncClient(
                    transport=transport, base_url="http://bench.local"
                ) as client:

                    async def _post_mixed(
                        idx: int,
                        c: int = conc,
                        cli: AsyncClient = client,
                    ) -> None:
                        await _post_bench_event(
                            client=cli,
                            token=ephemeral_token,
                            source_system="pg-mixed-bench",
                            conversation_id=f"bench-mixed-c{c}-{idx}",
                            idem_key=f"mixed-c{c}-{idx}-{uuid4().hex[:8]}",
                        )

                    contention_results.append(
                        await _run_concurrent_ops(
                            name="pg_mixed_ingestion_during_active_worker",
                            concurrency=conc,
                            total_ops=requests_per_level,
                            warmup_ops=0,
                            warmup_seconds=0.0,
                            op=_post_mixed,
                        )
                    )

        # Same-conversation CAS contention probe
        await _reset_benchmark_tables(engine)
        conv_repo = PostgresConversationRepository(session_factory)
        conv_id_cas = f"bench-cas-{uuid4().hex[:8]}"
        await conv_repo.create_conversation_atomic(
            conversation_id=conv_id_cas,
            agent_id="voice-agent-bench-01",
            triggering_event_id=uuid4(),
            occurred_at_utc=now,
        )
        cas_conflicts = 0
        cas_wins = 0

        async def _cas_racer(idx: int) -> None:
            nonlocal cas_conflicts, cas_wins
            _ = idx
            try:
                async with uow.transaction() as session:
                    await conv_repo.apply_transition_cas(
                        conversation_id=conv_id_cas,
                        expected_state_version=1,
                        new_state=ConversationState.ACTIVE,
                        last_processed_turn_index=0,
                        caller_verified=False,
                        disclosure_provided=False,
                        explicit_confirmation=False,
                        escalation_requested=False,
                        triggering_event_id=uuid4(),
                        transition_reason_code="CAS_CONTENTION_PROBE",
                        occurred_at_utc=now,
                        session=session,
                    )
                cas_wins += 1
            except StateVersionConflictError:
                cas_conflicts += 1

        await asyncio.gather(*(_cas_racer(i) for i in range(25)))
        await _reset_benchmark_tables(engine)

        return {
            "postgres_version": pg_version,
            "api_ingestion": [asdict(item) for item in api_results],
            "outbox_worker": [asdict(item) for item in worker_results],
            "postgres_audit_append": [asdict(item) for item in audit_append_results],
            "postgres_audit_verify": [asdict(item) for item in audit_verify_results],
            "postgres_mixed_contention": [asdict(item) for item in contention_results],
            "same_conversation_cas_probe": {
                "racers": 25,
                "wins": cas_wins,
                "state_version_conflicts": cas_conflicts,
            },
        }
    finally:
        await engine.dispose()


async def _async_main(args: argparse.Namespace) -> int:
    conc_levels = tuple(args.concurrency)
    chain_sizes = tuple(args.chain_sizes)
    db_url = os.environ.get("SENTINELVOICE_TEST_DATABASE_URL", "").strip()

    report: dict[str, Any] = {
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "mode": args.mode,
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "cpu_count_logical": os.cpu_count(),
            "test_db_url_configured": bool(db_url),
            "test_db_url_redacted": _redact_db_url(db_url),
        },
        "parameters": {
            "concurrency_levels": list(conc_levels),
            "warmup_ops": args.warmup,
            "requests_per_level": args.requests_per_level,
            "worker_events": args.worker_events,
            "chain_sizes": list(chain_sizes),
        },
    }

    if args.mode in ("cpu-only", "all"):
        cpu_pipeline = await _run_cpu_pipeline_benchmark(
            concurrency_levels=conc_levels,
            warmup_ops=args.warmup,
            measured_ops_per_level=args.requests_per_level,
        )
        cpu_audit_append, cpu_audit_verify = await _run_cpu_audit_benchmarks(
            concurrency_levels=conc_levels,
            warmup_ops=args.warmup,
            measured_ops_per_level=args.requests_per_level,
            chain_sizes=chain_sizes,
        )
        report["cpu_only"] = {
            "pipeline_normalize_policy_invariant": [asdict(item) for item in cpu_pipeline],
            "audit_sanitize_hash_append": [asdict(item) for item in cpu_audit_append],
            "audit_verify_chain": [asdict(item) for item in cpu_audit_verify],
        }

    if args.mode in ("postgres", "all"):
        if not db_url:
            report["postgres_blocked"] = (
                "SENTINELVOICE_TEST_DATABASE_URL is not set. "
                "Configure an isolated PostgreSQL test database URL and re-run."
            )
            print(json.dumps(report, indent=2))
            return 2
        try:
            report["postgres"] = await _run_postgres_benchmarks(
                db_url=db_url,
                allow_non_test_db=args.allow_non_test_db,
                concurrency_levels=conc_levels,
                warmup_ops=args.warmup,
                requests_per_level=args.requests_per_level,
                worker_events=args.worker_events,
                chain_sizes=chain_sizes,
            )
        except Exception as exc:
            safe_message = _sanitize_diagnostic_text(str(exc), db_url=db_url)
            error_info: dict[str, str] = {
                "type": type(exc).__name__,
                "message": safe_message,
            }
            if getattr(args, "debug", False):
                safe_tb = _sanitize_diagnostic_text(traceback.format_exc(), db_url=db_url)
                error_info["traceback"] = safe_tb
                print(safe_tb, file=sys.stderr)
            report["postgres_error"] = error_info
            print(json.dumps(report, indent=2))
            return 1

    output_json = json.dumps(report, indent=2)
    if args.json_out:
        Path(args.json_out).write_text(output_json, encoding="utf-8")
    print(output_json)
    return 0


def main() -> int:
    """CLI entrypoint for SentinelVoice R4 reproducible benchmark harness."""
    parser = argparse.ArgumentParser(description="SentinelVoice R4 reproducible benchmark harness.")
    parser.add_argument(
        "--mode",
        choices=("cpu-only", "postgres", "all"),
        default="cpu-only",
        help="Benchmark suite subset to execute.",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        nargs="+",
        default=[1, 5, 10, 25],
        help="Concurrency levels to sweep.",
    )
    parser.add_argument(
        "--warmup",
        type=int,
        default=25,
        help="Warm-up operations per benchmark before timing.",
    )
    parser.add_argument(
        "--requests-per-level",
        type=int,
        default=200,
        help="Measured operations per concurrency level.",
    )
    parser.add_argument(
        "--worker-events",
        type=int,
        default=100,
        help="Outbox backlog size for PostgreSQL worker drain benchmark.",
    )
    parser.add_argument(
        "--chain-sizes",
        type=int,
        nargs="+",
        default=[500, 1000, 2500, 5000],
        help="Audit chain sizes for paginated verification scaling.",
    )
    parser.add_argument(
        "--json-out",
        type=str,
        default="",
        help="Optional path to persist JSON benchmark output.",
    )
    parser.add_argument(
        "--allow-non-test-db",
        action="store_true",
        help="Override safety guard requiring 'test' or 'bench' in PostgreSQL database name.",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Include credential-redacted tracebacks on diagnostic failures.",
    )
    args = parser.parse_args()
    return asyncio.run(_async_main(args))


if __name__ == "__main__":
    raise SystemExit(main())
