"""Contracts for Module 11: Observability and Metrics."""

from typing import Protocol


class MetricsRecorderProtocol(Protocol):
    """Interface for operational counters, gauges, and latency observations."""

    def increment(
        self,
        name: str,
        value: int = 1,
        *,
        labels: dict[str, str] | None = None,
    ) -> None:
        """Increment a named operational counter."""
        ...

    def set_gauge(
        self,
        name: str,
        value: float,
        *,
        labels: dict[str, str] | None = None,
    ) -> None:
        """Set a named operational gauge value."""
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
