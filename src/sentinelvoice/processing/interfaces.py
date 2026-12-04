"""Contracts for Module 4: Asynchronous Processing."""

from typing import Protocol
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from sentinelvoice.domain.models import OutboxRecord


class ProcessingJob(BaseModel):
    """Unit of work scheduled onto the bounded AsyncIO worker pool."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_id: UUID
    attempt: int = Field(default=1, ge=1)


class AsyncTaskDispatcherProtocol(Protocol):
    """Lifecycle and enqueue contract for asynchronous event evaluation."""

    async def start(self) -> None:
        """Start worker tasks and sweep uncompleted durable events."""
        ...

    async def stop(self) -> None:
        """Drain or cancel worker tasks cleanly on shutdown."""
        ...

    async def enqueue(self, job: ProcessingJob) -> None:
        """Submit a job with explicit backpressure if queue capacity is exhausted."""
        ...


class OutboxEventHandlerProtocol(Protocol):
    """At-least-once event handler contract; implementations MUST be idempotent."""

    async def handle(self, event: OutboxRecord) -> None:
        """Process a claimed outbox event safely under at-least-once delivery."""
        ...
