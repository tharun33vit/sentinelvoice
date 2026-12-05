"""Asynchronous PostgreSQL transactional outbox worker with lease heartbeats."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

from sentinelvoice.audit.models import (
    AuditActorType,
    AuditEntryInput,
    AuditEventCategory,
)
from sentinelvoice.config.settings import Settings
from sentinelvoice.domain.errors import (
    DatabaseUnavailableError,
    InvalidOutboxTransitionError,
    OutboxLeaseLostError,
    PermanentHandlerError,
    RetryableHandlerError,
    SentinelVoiceError,
)
from sentinelvoice.domain.models import OutboxRecord, OutboxStatus
from sentinelvoice.observability.interfaces import MetricsRecorderProtocol
from sentinelvoice.observability.logging import redact_sensitive_fields
from sentinelvoice.observability.metrics import InMemoryMetricsRecorder
from sentinelvoice.persistence.interfaces import OutboxRepositoryProtocol
from sentinelvoice.processing.interfaces import OutboxEventHandlerProtocol

if TYPE_CHECKING:
    from sentinelvoice.audit.interfaces import AuditTrailServiceProtocol

_logger = logging.getLogger("sentinelvoice.worker")


def _default_utc_clock() -> datetime:
    return datetime.now(UTC)


class OutboxWorkerConfig(BaseModel):
    """Validated runtime configuration for OutboxWorker."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    batch_size: int = Field(default=10, ge=1, le=500)
    poll_interval_seconds: float = Field(default=0.5, ge=0.005, le=60.0)
    max_concurrency: int = Field(default=8, ge=1, le=256)
    lease_duration_seconds: float = Field(default=30.0, gt=0.0, le=3600.0)
    heartbeat_interval_seconds: float = Field(default=10.0, gt=0.0, le=1800.0)
    max_lease_reclaims: int = Field(default=3, ge=1, le=50)
    max_retry_attempts: int = Field(default=3, ge=1, le=20)
    retry_backoff_base_seconds: float = Field(default=0.5, ge=0.01, le=30.0)
    handler_timeout_seconds: float = Field(default=25.0, gt=0.0, le=3600.0)

    @model_validator(mode="after")
    def validate_heartbeat_lt_lease(self) -> OutboxWorkerConfig:
        """Ensure lease renewal runs strictly faster than lease expiration."""
        if self.heartbeat_interval_seconds >= self.lease_duration_seconds:
            raise ValueError(
                "heartbeat_interval_seconds must be strictly less than lease_duration_seconds."
            )
        return self

    @classmethod
    def from_settings(cls, settings: Settings) -> OutboxWorkerConfig:
        """Build validated worker configuration from application Settings."""
        return cls(
            batch_size=settings.outbox_batch_size,
            poll_interval_seconds=settings.outbox_poll_interval_seconds,
            max_concurrency=settings.worker_concurrency,
            lease_duration_seconds=settings.outbox_lease_seconds,
            heartbeat_interval_seconds=settings.outbox_heartbeat_interval_seconds,
            max_lease_reclaims=settings.outbox_max_lease_reclaims,
            max_retry_attempts=settings.max_retry_attempts,
            retry_backoff_base_seconds=settings.retry_backoff_base_seconds,
            handler_timeout_seconds=settings.outbox_handler_timeout_seconds,
        )


class OutboxWorker:
    """Bounded concurrent AsyncIO worker polling PostgreSQL outbox safely."""

    def __init__(
        self,
        *,
        outbox_repository: OutboxRepositoryProtocol,
        handler: OutboxEventHandlerProtocol,
        config: OutboxWorkerConfig,
        metrics: MetricsRecorderProtocol | None = None,
        clock: Callable[[], datetime] | None = None,
        audit_service: AuditTrailServiceProtocol | None = None,
    ) -> None:
        self._outbox_repo = outbox_repository
        self._handler = handler
        self._config = config
        self._metrics: MetricsRecorderProtocol = (
            metrics if metrics is not None else InMemoryMetricsRecorder()
        )
        self._clock: Callable[[], datetime] = clock if clock is not None else _default_utc_clock
        self._audit_service = audit_service

        self._stop_event = asyncio.Event()
        self._dispatcher_task: asyncio.Task[None] | None = None
        self._active_tasks: set[asyncio.Task[None]] = set()
        self._active_concurrency = 0
        self._semaphore = asyncio.Semaphore(config.max_concurrency)
        self._fatal_error: str | None = None

    @property
    def metrics(self) -> MetricsRecorderProtocol:
        """Expose configured metrics recorder."""
        return self._metrics

    @property
    def active_concurrency(self) -> int:
        """Current number of actively executing outbox handlers."""
        return self._active_concurrency

    @property
    def fatal_error(self) -> str | None:
        """Return sanitized error type if the background dispatcher crashed fatally."""
        return self._fatal_error

    @property
    def is_running(self) -> bool:
        """Return True while the background dispatcher task is active."""
        return self._dispatcher_task is not None and not self._dispatcher_task.done()

    @property
    def is_healthy(self) -> bool:
        """Return False if the dispatcher failed fatally or exited without stop()."""
        if self._fatal_error is not None:
            return False
        if (
            self._dispatcher_task is not None
            and self._dispatcher_task.done()
            and not self._stop_event.is_set()
        ):
            return False
        return True

    async def start(self) -> None:
        """Start background polling loop (idempotent if already started)."""
        if self.is_running:
            return
        self._fatal_error = None
        self._stop_event.clear()
        self._dispatcher_task = asyncio.create_task(self._run_loop())

    async def stop(self, *, timeout_seconds: float = 10.0) -> None:
        """Signal shutdown, retrieve dispatcher state, drain in-flight tasks, and cancel."""
        self._stop_event.set()
        if self._dispatcher_task is not None:
            try:
                await asyncio.wait_for(self._dispatcher_task, timeout=timeout_seconds)
            except TimeoutError:
                self._dispatcher_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await self._dispatcher_task
            except Exception as exc:
                safe_type = type(exc).__name__
                if self._fatal_error is None:
                    self._fatal_error = safe_type
                _logger.error(
                    "outbox_worker_dispatcher_stopped_with_error %s",
                    redact_sensitive_fields({"error_type": safe_type}),
                )
            self._dispatcher_task = None

        if self._active_tasks:
            pending = tuple(self._active_tasks)
            _, still_running = await asyncio.wait(pending, timeout=timeout_seconds)
            if still_running:
                for task in still_running:
                    task.cancel()
                await asyncio.gather(*still_running, return_exceptions=True)

        self._active_concurrency = 0
        self._metrics.set_gauge("outbox_worker_active_concurrency", 0.0)

    async def run_once(self) -> int:
        """Claim up to available concurrency slots and dispatch handler tasks once."""
        available_slots = self._config.max_concurrency - len(self._active_tasks)
        if available_slots <= 0:
            return 0

        claim_limit = min(self._config.batch_size, available_slots)
        try:
            batch = await self._outbox_repo.claim_batch(
                limit=claim_limit,
                now_utc=self._clock(),
                lease_duration_seconds=self._config.lease_duration_seconds,
                max_lease_reclaims=self._config.max_lease_reclaims,
            )
        except DatabaseUnavailableError:
            self._metrics.increment("outbox_poll_errors_total")
            _logger.warning("outbox_poll_db_unavailable")
            return 0

        if batch.reclaimed_count > 0:
            self._metrics.increment("outbox_lease_reclaims_total", value=batch.reclaimed_count)
        if batch.dead_lettered_count > 0:
            self._metrics.increment(
                "outbox_dead_letter_total",
                value=batch.dead_lettered_count,
                labels={"reason": "lease_reclaim_limit"},
            )
        if not batch.records:
            return 0

        self._metrics.increment("outbox_events_claimed_total", value=len(batch.records))

        for record in batch.records:
            await self._semaphore.acquire()
            task = asyncio.create_task(self._run_guarded(record))
            self._active_tasks.add(task)
            task.add_done_callback(self._active_tasks.discard)

        return len(batch.records)

    async def run_once_and_drain(self) -> int:
        """Deterministic helper: claim one batch and await all spawned handlers."""
        claimed_count = await self.run_once()
        if self._active_tasks:
            await asyncio.gather(*tuple(self._active_tasks), return_exceptions=True)
        return claimed_count

    async def _run_loop(self) -> None:
        """Continuous polling loop until stop() is signaled or a fatal error occurs."""
        try:
            while not self._stop_event.is_set():
                claimed = await self.run_once()
                if claimed > 0 and len(self._active_tasks) < self._config.max_concurrency:
                    continue
                try:
                    await asyncio.wait_for(
                        self._stop_event.wait(),
                        timeout=self._config.poll_interval_seconds,
                    )
                except TimeoutError:
                    continue
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            safe_type = type(exc).__name__
            self._fatal_error = safe_type
            self._metrics.increment("outbox_worker_fatal_errors_total")
            _logger.critical(
                "outbox_worker_dispatcher_failed %s",
                redact_sensitive_fields({"error_type": safe_type}),
            )
            raise

    async def _run_guarded(self, record: OutboxRecord) -> None:
        """Track concurrency gauge and release semaphore around _process_record."""
        self._active_concurrency += 1
        self._metrics.set_gauge("outbox_worker_active_concurrency", float(self._active_concurrency))
        try:
            await self._process_record(record)
        finally:
            self._active_concurrency -= 1
            self._metrics.set_gauge(
                "outbox_worker_active_concurrency", float(self._active_concurrency)
            )
            self._semaphore.release()

    async def _heartbeat_loop(
        self,
        *,
        outbox_id: UUID,
        lease_token: UUID,
        handler_task: asyncio.Task[None],
        done_event: asyncio.Event,
    ) -> None:
        """Periodically renew lease while handler executes; cancel handler if lease is lost."""
        while not done_event.is_set() and not self._stop_event.is_set():
            try:
                await asyncio.wait_for(
                    done_event.wait(),
                    timeout=self._config.heartbeat_interval_seconds,
                )
                return
            except TimeoutError:
                if done_event.is_set() or self._stop_event.is_set():
                    return
                try:
                    await self._outbox_repo.renew_lease(
                        outbox_id=outbox_id,
                        lease_token=lease_token,
                        now_utc=self._clock(),
                        lease_duration_seconds=self._config.lease_duration_seconds,
                    )
                except (OutboxLeaseLostError, InvalidOutboxTransitionError):
                    self._metrics.increment("outbox_lease_lost_total")
                    _logger.warning(
                        "outbox_heartbeat_lease_lost %s",
                        redact_sensitive_fields({"outbox_id": str(outbox_id)}),
                    )
                    handler_task.cancel()
                    return
                except DatabaseUnavailableError:
                    _logger.warning(
                        "outbox_heartbeat_db_unavailable %s",
                        redact_sensitive_fields({"outbox_id": str(outbox_id)}),
                    )

    async def _process_record(self, record: OutboxRecord) -> None:
        """Execute handler with heartbeat outside DB transactions, then persist outcome."""
        if record.lease_token is None:
            _logger.error(
                "outbox_missing_lease_token %s",
                redact_sensitive_fields({"outbox_id": str(record.id)}),
            )
            return

        lease_token = record.lease_token
        started = time.perf_counter()
        done_event = asyncio.Event()
        handler_task = asyncio.create_task(self._handler.handle(record))
        heartbeat_task = asyncio.create_task(
            self._heartbeat_loop(
                outbox_id=record.id,
                lease_token=lease_token,
                handler_task=handler_task,
                done_event=done_event,
            )
        )

        try:
            await asyncio.wait_for(handler_task, timeout=self._config.handler_timeout_seconds)
        except TimeoutError:
            handler_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await handler_task
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            self._metrics.observe_duration_ms("outbox_processing_duration_ms", elapsed_ms)
            await self._record_retryable_failure(record, lease_token, "HANDLER_TIMEOUT")
            return
        except asyncio.CancelledError:
            handler_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await handler_task
            raise
        except PermanentHandlerError as exc:
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            self._metrics.observe_duration_ms("outbox_processing_duration_ms", elapsed_ms)
            await self._record_permanent_failure(record, lease_token, exc.error_code)
            return
        except RetryableHandlerError as exc:
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            self._metrics.observe_duration_ms("outbox_processing_duration_ms", elapsed_ms)
            await self._record_retryable_failure(record, lease_token, exc.error_code)
            return
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            self._metrics.observe_duration_ms("outbox_processing_duration_ms", elapsed_ms)
            safe_code = f"UNHANDLED_{type(exc).__name__.upper()}"
            await self._record_retryable_failure(record, lease_token, safe_code)
            return
        finally:
            done_event.set()
            if not heartbeat_task.done():
                heartbeat_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await heartbeat_task

        elapsed_ms = (time.perf_counter() - started) * 1000.0
        self._metrics.observe_duration_ms("outbox_processing_duration_ms", elapsed_ms)

        try:
            await self._outbox_repo.mark_completed(
                outbox_id=record.id,
                lease_token=lease_token,
                processed_at=self._clock(),
            )
            self._metrics.increment("outbox_events_completed_total")
            _logger.info(
                "outbox_event_completed %s",
                redact_sensitive_fields(
                    {
                        "outbox_id": str(record.id),
                        "ingestion_event_id": str(record.ingestion_event_id),
                        "event_type": record.event_type.value,
                        "duration_ms": round(elapsed_ms, 2),
                    }
                ),
            )
        except (OutboxLeaseLostError, InvalidOutboxTransitionError):
            self._metrics.increment("outbox_lease_lost_total")
            _logger.warning(
                "outbox_completion_lease_lost %s",
                redact_sensitive_fields(
                    {
                        "outbox_id": str(record.id),
                        "ingestion_event_id": str(record.ingestion_event_id),
                    }
                ),
            )
        except DatabaseUnavailableError:
            self._metrics.increment("outbox_completion_db_errors_total")
            _logger.warning(
                "outbox_completion_db_unavailable %s",
                redact_sensitive_fields({"outbox_id": str(record.id)}),
            )

    async def _record_retryable_failure(
        self,
        record: OutboxRecord,
        lease_token: UUID,
        error_code: str,
    ) -> None:
        """Persist bounded retry or dead-letter transition safely."""
        self._metrics.increment("outbox_retryable_failures_total")
        backoff_seconds = self._config.retry_backoff_base_seconds * (2**record.attempt_count)
        next_attempt_at = self._clock() + timedelta(seconds=backoff_seconds)
        try:
            new_status = await self._outbox_repo.mark_retry_or_dead_letter(
                outbox_id=record.id,
                lease_token=lease_token,
                max_attempts=self._config.max_retry_attempts,
                next_attempt_at=next_attempt_at,
                error_code=error_code,
            )
            if new_status == OutboxStatus.DEAD_LETTER:
                self._metrics.increment(
                    "outbox_dead_letter_total",
                    labels={"reason": "retries_exhausted"},
                )
            await self._emit_outbox_audit(
                record=record,
                category=(
                    AuditEventCategory.OUTBOX_DEAD_LETTER
                    if new_status == OutboxStatus.DEAD_LETTER
                    else AuditEventCategory.OUTBOX_RETRY
                ),
                error_code=error_code,
                attempt=record.attempt_count + 1,
            )
            _logger.warning(
                "outbox_event_retry_recorded %s",
                redact_sensitive_fields(
                    {
                        "outbox_id": str(record.id),
                        "ingestion_event_id": str(record.ingestion_event_id),
                        "next_status": new_status.value,
                        "attempt_count": record.attempt_count + 1,
                        "error_code": error_code,
                    }
                ),
            )
        except (OutboxLeaseLostError, InvalidOutboxTransitionError):
            self._metrics.increment("outbox_lease_lost_total")
            _logger.warning(
                "outbox_retry_lease_lost %s",
                redact_sensitive_fields({"outbox_id": str(record.id)}),
            )
        except DatabaseUnavailableError:
            self._metrics.increment("outbox_retry_db_errors_total")
            _logger.warning(
                "outbox_retry_db_unavailable %s",
                redact_sensitive_fields({"outbox_id": str(record.id)}),
            )

    async def _record_permanent_failure(
        self,
        record: OutboxRecord,
        lease_token: UUID,
        error_code: str,
    ) -> None:
        """Immediately quarantine permanent handler failures into dead_letter."""
        self._metrics.increment("outbox_permanent_failures_total")
        try:
            await self._outbox_repo.mark_retry_or_dead_letter(
                outbox_id=record.id,
                lease_token=lease_token,
                max_attempts=1,
                next_attempt_at=self._clock(),
                error_code=error_code,
            )
            self._metrics.increment(
                "outbox_dead_letter_total",
                labels={"reason": "permanent_failure"},
            )
            await self._emit_outbox_audit(
                record=record,
                category=AuditEventCategory.OUTBOX_DEAD_LETTER,
                error_code=error_code,
                attempt=record.attempt_count + 1,
            )
            _logger.error(
                "outbox_event_permanent_dead_letter %s",
                redact_sensitive_fields(
                    {
                        "outbox_id": str(record.id),
                        "ingestion_event_id": str(record.ingestion_event_id),
                        "error_code": error_code,
                    }
                ),
            )
        except (OutboxLeaseLostError, InvalidOutboxTransitionError):
            self._metrics.increment("outbox_lease_lost_total")
            _logger.warning(
                "outbox_permanent_failure_lease_lost %s",
                redact_sensitive_fields({"outbox_id": str(record.id)}),
            )
        except DatabaseUnavailableError:
            self._metrics.increment("outbox_retry_db_errors_total")
            _logger.warning(
                "outbox_permanent_failure_db_unavailable %s",
                redact_sensitive_fields({"outbox_id": str(record.id)}),
            )

    async def _emit_outbox_audit(
        self,
        *,
        record: OutboxRecord,
        category: AuditEventCategory,
        error_code: str,
        attempt: int,
    ) -> None:
        """Record operational outbox diagnostics using explicitly documented best-effort policy."""
        if self._audit_service is None:
            self._metrics.increment(
                "outbox_operational_audit_skipped_total",
                labels={"category": category.value},
            )
            _logger.warning(
                "outbox_operational_audit_skipped reason=AUDIT_SERVICE_NOT_CONFIGURED category=%s",
                category.value,
            )
            return
        raw_conv = record.payload.get("conversation_id")
        conversation_id = raw_conv if isinstance(raw_conv, str) and raw_conv.strip() else None
        try:
            await self._audit_service.record_event(
                AuditEntryInput(
                    event_id=record.ingestion_event_id,
                    conversation_id=conversation_id,
                    ingestion_event_id=record.ingestion_event_id,
                    outbox_event_id=record.id,
                    event_type=category,
                    actor_type=AuditActorType.OUTBOX_WORKER,
                    actor_reference="outbox_worker",
                    reason_code=error_code,
                    structured_evidence={
                        "attempt": attempt,
                        "reclaim_count": record.reclaim_count,
                        "error_code": error_code,
                    },
                    occurred_at=self._clock(),
                    correlation_id=conversation_id or str(record.ingestion_event_id),
                    idempotency_key=(
                        f"outbox-{category.value.lower()}:{record.id}:{record.reclaim_count}:{attempt}"
                    ),
                )
            )
        except SentinelVoiceError as exc:
            self._metrics.increment(
                "outbox_operational_audit_failed_total",
                labels={"category": category.value, "error_code": exc.error_code},
            )
            _logger.warning(
                "outbox_operational_audit_failed category=%s error_code=%s",
                category.value,
                exc.error_code,
            )
