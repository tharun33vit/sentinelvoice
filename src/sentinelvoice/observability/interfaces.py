"""Contracts for Module 11: Observability and Metrics."""

from typing import Protocol


class MetricsRecorderProtocol(Protocol):
    """Interface for operational counters and latency histograms (Phase 1+)."""

    def increment(self, name: str, *, labels: dict[str, str] | None = None) -> None:
        """Increment a named operational counter."""
        ...

    def observe_duration_ms(
        self,
        name: str,
        value_ms: float,
        *,
        labels: dict[str, str] | None = None,
    ) -> None:
        """Record a duration observation in milliseconds."""
        ...
