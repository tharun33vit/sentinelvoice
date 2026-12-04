"""Deterministic unit tests for OutboxWorker lifecycle, heartbeat, retries, and metrics."""

import asyncio
import logging
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest

from sentinelvoice.domain.errors import (
    DatabaseUnavailableError,
    OutboxLeaseLostError,
    PermanentHandlerError,
    RetryableHandlerError,
)
from sentinelvoice.domain.models import EventType, OutboxRecord, OutboxStatus
from sentinelvoice.observability.metrics import InMemoryMetricsRecorder
from sentinelvoice.persistence.interfaces import OutboxClaimBatch
from sentinelvoice.processing.worker import OutboxWorker, OutboxWorkerConfig


def _make_outbox_record(
    *,
    now: datetime,
    attempt_count: int = 0,
    reclaim_count: int = 0,
) -> OutboxRecord:
    return OutboxRecord(
        id=uuid4(),
        ingestion_event_id=uuid4(),
        event_type=EventType.CONVERSATION_COMPLETED,
        payload={
            "turns": [{"speaker": "caller", "text": "SUPER_SECRET_CALLER_TRANSCRIPT"}],
            "api_key": "never-log-me",
        },
        status=OutboxStatus.PENDING,
        attempt_count=attempt_count,
        reclaim_count=reclaim_count,
        next_attempt_at=now,
        created_at=now,
    )


class _FakeOutboxRepo:
    """In-memory deterministic repository double for OutboxWorker unit tests."""

    def __init__(self, *, fail_on_claim: bool = False) -> None:
        self.records: dict[UUID, OutboxRecord] = {}
        self.fail_on_claim = fail_on_claim
        self.fail_next_renew_with_lease_lost = False
        self.renew_calls: list[tuple[UUID, UUID]] = []
        self.completed_calls: list[tuple[UUID, UUID]] = []
        self.retry_calls: list[tuple[UUID, UUID, int, datetime, str]] = []
        self.claim_limits: list[int] = []

    def add(self, record: OutboxRecord) -> None:
        self.records[record.id] = record

    async def claim_batch(
        self,
        *,
        limit: int,
        now_utc: datetime,
        lease_duration_seconds: float = 30.0,
        max_lease_reclaims: int = 3,
    ) -> OutboxClaimBatch:
        self.claim_limits.append(limit)
        if self.fail_on_claim:
            raise DatabaseUnavailableError()

        claimed: list[OutboxRecord] = []
        reclaimed = 0
        dead_lettered = 0

        for outbox_id, rec in list(self.records.items()):
            if len(claimed) >= limit:
                break
            due = (
                rec.status in (OutboxStatus.PENDING, OutboxStatus.RETRYING)
                and rec.next_attempt_at <= now_utc
            )
            expired = (
                rec.status == OutboxStatus.PROCESSING
                and rec.locked_until is not None
                and rec.locked_until <= now_utc
            )
            if not (due or expired):
                continue

            next_reclaim = rec.reclaim_count
            if expired:
                reclaimed += 1
                next_reclaim += 1
                if next_reclaim > max_lease_reclaims:
                    dead_lettered += 1
                    self.records[outbox_id] = rec.model_copy(
                        update={
                            "status": OutboxStatus.DEAD_LETTER,
                            "reclaim_count": next_reclaim,
                            "locked_until": None,
                            "lease_token": None,
                            "last_error_code": "LEASE_RECLAIM_LIMIT_EXCEEDED",
                        }
                    )
                    continue

            updated = rec.model_copy(
                update={
                    "status": OutboxStatus.PROCESSING,
                    "reclaim_count": next_reclaim,
                    "locked_until": now_utc + timedelta(seconds=lease_duration_seconds),
                    "lease_token": uuid4(),
                }
            )
            self.records[outbox_id] = updated
            claimed.append(updated)

        return OutboxClaimBatch(
            records=tuple(claimed),
            reclaimed_count=reclaimed,
            dead_lettered_count=dead_lettered,
        )

    async def claim_pending_events(
        self,
        *,
        limit: int,
        now_utc: datetime,
        lease_duration_seconds: float = 30.0,
        max_lease_reclaims: int = 3,
    ) -> tuple[OutboxRecord, ...]:
        batch = await self.claim_batch(
            limit=limit,
            now_utc=now_utc,
            lease_duration_seconds=lease_duration_seconds,
            max_lease_reclaims=max_lease_reclaims,
        )
        return batch.records

    async def renew_lease(
        self,
        *,
        outbox_id: UUID,
        lease_token: UUID,
        now_utc: datetime,
        lease_duration_seconds: float,
    ) -> datetime:
        self.renew_calls.append((outbox_id, lease_token))
        if self.fail_next_renew_with_lease_lost:
            raise OutboxLeaseLostError()
        rec = self.records[outbox_id]
        if rec.lease_token != lease_token:
            raise OutboxLeaseLostError()
        new_until = now_utc + timedelta(seconds=lease_duration_seconds)
        self.records[outbox_id] = rec.model_copy(update={"locked_until": new_until})
        return new_until

    async def mark_completed(
        self,
        *,
        outbox_id: UUID,
        lease_token: UUID,
        processed_at: datetime,
    ) -> None:
        rec = self.records[outbox_id]
        if rec.lease_token != lease_token:
            raise OutboxLeaseLostError()
        self.completed_calls.append((outbox_id, lease_token))
        self.records[outbox_id] = rec.model_copy(
            update={
                "status": OutboxStatus.COMPLETED,
                "processed_at": processed_at,
                "locked_until": None,
                "lease_token": None,
            }
        )

    async def mark_retry_or_dead_letter(
        self,
        *,
        outbox_id: UUID,
        lease_token: UUID,
        max_attempts: int,
        next_attempt_at: datetime,
        error_code: str,
    ) -> OutboxStatus:
        rec = self.records[outbox_id]
        if rec.lease_token != lease_token:
            raise OutboxLeaseLostError()
        self.retry_calls.append((outbox_id, lease_token, max_attempts, next_attempt_at, error_code))
        next_count = rec.attempt_count + 1
        new_status = (
            OutboxStatus.DEAD_LETTER if next_count >= max_attempts else OutboxStatus.RETRYING
        )
        self.records[outbox_id] = rec.model_copy(
            update={
                "status": new_status,
                "attempt_count": next_count,
                "next_attempt_at": next_attempt_at,
                "last_error_code": error_code,
                "locked_until": None,
                "lease_token": None,
            }
        )
        return new_status

    async def get_by_ingestion_event_id(self, ingestion_event_id: UUID) -> OutboxRecord | None:
        for rec in self.records.values():
            if rec.ingestion_event_id == ingestion_event_id:
                return rec
        return None


def _base_config() -> OutboxWorkerConfig:
    return OutboxWorkerConfig(
        batch_size=5,
        poll_interval_seconds=0.01,
        max_concurrency=3,
        lease_duration_seconds=5.0,
        heartbeat_interval_seconds=2.0,
        max_lease_reclaims=2,
        max_retry_attempts=3,
        retry_backoff_base_seconds=1.0,
        handler_timeout_seconds=4.0,
    )


@pytest.mark.unit
async def test_worker_success_metrics_and_safe_logging(caplog: pytest.LogCaptureFixture) -> None:
    """Successful handler marks completion with lease token and never logs sensitive text."""
    now = datetime(2026, 12, 4, 10, 0, 0, tzinfo=UTC)
    repo = _FakeOutboxRepo()
    record = _make_outbox_record(now=now)
    repo.add(record)

    handled: list[UUID] = []

    class _OkHandler:
        async def handle(self, event: OutboxRecord) -> None:
            handled.append(event.id)

    metrics = InMemoryMetricsRecorder()
    worker = OutboxWorker(
        outbox_repository=repo,
        handler=_OkHandler(),
        config=_base_config(),
        metrics=metrics,
        clock=lambda: now,
    )

    with caplog.at_level(logging.INFO, logger="sentinelvoice.worker"):
        claimed = await worker.run_once_and_drain()

    assert claimed == 1
    assert handled == [record.id]
    assert repo.records[record.id].status == OutboxStatus.COMPLETED
    assert metrics.get_counter("outbox_events_claimed_total") == 1
    assert metrics.get_counter("outbox_events_completed_total") == 1
    assert metrics.get_gauge("outbox_worker_active_concurrency") == 0.0
    assert len(metrics.get_durations_ms("outbox_processing_duration_ms")) == 1
    assert "SUPER_SECRET_CALLER_TRANSCRIPT" not in caplog.text
    assert "never-log-me" not in caplog.text


@pytest.mark.unit
async def test_worker_retryable_permanent_and_timeout_failures() -> None:
    """Worker routes retryable, permanent, repeated, and timed-out failures deterministically."""
    current_time = datetime(2026, 12, 4, 10, 0, 0, tzinfo=UTC)
    repo = _FakeOutboxRepo()
    metrics = InMemoryMetricsRecorder()

    rec_retry = _make_outbox_record(now=current_time)
    rec_perm = _make_outbox_record(now=current_time)
    rec_timeout = _make_outbox_record(now=current_time)
    repo.add(rec_retry)
    repo.add(rec_perm)
    repo.add(rec_timeout)

    class _MixedHandler:
        async def handle(self, event: OutboxRecord) -> None:
            if event.id == rec_retry.id:
                raise RetryableHandlerError("temp blip", error_code="TEMP_BLIP")
            if event.id == rec_perm.id:
                raise PermanentHandlerError("bad schema", error_code="BAD_SCHEMA")
            await asyncio.sleep(1.0)

    cfg = _base_config().model_copy(
        update={
            "handler_timeout_seconds": 0.02,
            "max_retry_attempts": 2,
            "retry_backoff_base_seconds": 5.0,
        }
    )
    worker = OutboxWorker(
        outbox_repository=repo,
        handler=_MixedHandler(),
        config=cfg,
        metrics=metrics,
        clock=lambda: current_time,
    )

    await worker.run_once_and_drain()

    assert repo.records[rec_retry.id].status == OutboxStatus.RETRYING
    assert repo.records[rec_retry.id].attempt_count == 1
    assert repo.records[rec_retry.id].last_error_code == "TEMP_BLIP"
    assert repo.records[rec_retry.id].next_attempt_at == current_time + timedelta(seconds=5)

    assert repo.records[rec_perm.id].status == OutboxStatus.DEAD_LETTER
    assert repo.records[rec_perm.id].last_error_code == "BAD_SCHEMA"

    assert repo.records[rec_timeout.id].status == OutboxStatus.RETRYING
    assert repo.records[rec_timeout.id].last_error_code == "HANDLER_TIMEOUT"

    # Advance clock past backoff; second retryable failure exhausts max_attempts=2 -> DEAD_LETTER
    current_time = current_time + timedelta(seconds=10)
    await worker.run_once_and_drain()
    assert repo.records[rec_retry.id].status == OutboxStatus.DEAD_LETTER
    assert (
        metrics.get_counter("outbox_dead_letter_total", labels={"reason": "retries_exhausted"}) >= 1
    )
    assert (
        metrics.get_counter("outbox_dead_letter_total", labels={"reason": "permanent_failure"}) == 1
    )


@pytest.mark.unit
async def test_worker_heartbeat_renews_and_aborts_on_lost_lease() -> None:
    """Heartbeat renews active leases and cancels handler immediately if lease is lost."""
    now = datetime(2026, 12, 4, 10, 0, 0, tzinfo=UTC)
    repo = _FakeOutboxRepo()
    metrics = InMemoryMetricsRecorder()
    rec = _make_outbox_record(now=now)
    repo.add(rec)

    class _SlowHandler:
        async def handle(self, event: OutboxRecord) -> None:
            _ = event
            await asyncio.sleep(0.08)

    cfg = _base_config().model_copy(
        update={
            "lease_duration_seconds": 0.2,
            "heartbeat_interval_seconds": 0.02,
            "handler_timeout_seconds": 1.0,
        }
    )
    worker = OutboxWorker(
        outbox_repository=repo,
        handler=_SlowHandler(),
        config=cfg,
        metrics=metrics,
        clock=lambda: now,
    )
    await worker.run_once_and_drain()
    assert len(repo.renew_calls) >= 1
    assert repo.records[rec.id].status == OutboxStatus.COMPLETED

    # Now test lost lease during heartbeat cancels handler and does not complete
    rec2 = _make_outbox_record(now=now)
    repo.add(rec2)
    repo.fail_next_renew_with_lease_lost = True
    cancelled_flag = False

    class _CancellableHandler:
        async def handle(self, event: OutboxRecord) -> None:
            nonlocal cancelled_flag
            _ = event
            try:
                await asyncio.sleep(1.0)
            except asyncio.CancelledError:
                cancelled_flag = True
                raise

    worker2 = OutboxWorker(
        outbox_repository=repo,
        handler=_CancellableHandler(),
        config=cfg,
        metrics=metrics,
        clock=lambda: now,
    )
    await worker2.run_once_and_drain()
    assert cancelled_flag is True
    assert metrics.get_counter("outbox_lease_lost_total") >= 1
    assert repo.records[rec2.id].status == OutboxStatus.PROCESSING


@pytest.mark.unit
async def test_worker_graceful_shutdown_cancels_inflight_without_ack() -> None:
    """Stopping worker cancels long-running handler without marking event completed."""
    now = datetime(2026, 12, 4, 10, 0, 0, tzinfo=UTC)
    repo = _FakeOutboxRepo()
    rec = _make_outbox_record(now=now)
    repo.add(rec)

    started = asyncio.Event()

    class _BlockingHandler:
        async def handle(self, event: OutboxRecord) -> None:
            _ = event
            started.set()
            await asyncio.sleep(5.0)

    worker = OutboxWorker(
        outbox_repository=repo,
        handler=_BlockingHandler(),
        config=_base_config(),
        clock=lambda: now,
    )
    await worker.start()
    await asyncio.wait_for(started.wait(), timeout=1.0)
    await worker.stop(timeout_seconds=0.05)

    assert repo.completed_calls == []
    assert repo.records[rec.id].status == OutboxStatus.PROCESSING
    assert worker.active_concurrency == 0


@pytest.mark.unit
async def test_worker_respects_concurrency_bound_and_survives_db_outage() -> None:
    """Worker caps concurrency strictly at max_concurrency and tolerates poll DB failures."""
    now = datetime(2026, 12, 4, 10, 0, 0, tzinfo=UTC)
    repo = _FakeOutboxRepo(fail_on_claim=True)
    metrics = InMemoryMetricsRecorder()

    peak_active = 0
    current_active = 0

    class _ConcurrentHandler:
        async def handle(self, event: OutboxRecord) -> None:
            nonlocal peak_active, current_active
            _ = event
            current_active += 1
            peak_active = max(peak_active, current_active)
            await asyncio.sleep(0.02)
            current_active -= 1

    cfg = _base_config().model_copy(update={"max_concurrency": 2, "batch_size": 10})
    worker = OutboxWorker(
        outbox_repository=repo,
        handler=_ConcurrentHandler(),
        config=cfg,
        metrics=metrics,
        clock=lambda: now,
    )

    assert await worker.run_once_and_drain() == 0
    assert metrics.get_counter("outbox_poll_errors_total") == 1

    repo.fail_on_claim = False
    for _ in range(5):
        repo.add(_make_outbox_record(now=now))

    await worker.start()
    deadline = asyncio.get_running_loop().time() + 2.0
    while asyncio.get_running_loop().time() < deadline:
        completed = sum(1 for rec in repo.records.values() if rec.status == OutboxStatus.COMPLETED)
        if completed == 5:
            break
        await asyncio.sleep(0.01)
    await worker.stop(timeout_seconds=1.0)

    assert all(rec.status == OutboxStatus.COMPLETED for rec in repo.records.values())
    assert peak_active <= 2
    assert all(limit <= 2 for limit in repo.claim_limits)
