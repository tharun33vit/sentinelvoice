"""In-memory operational metrics recorder for deterministic worker observability."""

from collections import defaultdict

MetricKey = tuple[str, tuple[tuple[str, str], ...]]


def _make_key(name: str, labels: dict[str, str] | None) -> MetricKey:
    frozen_labels = tuple(sorted(labels.items())) if labels else ()
    return (name, frozen_labels)


class InMemoryMetricsRecorder:
    """Thread/task-safe in-memory counters, gauges, and duration observations."""

    def __init__(self) -> None:
        self._counters: dict[MetricKey, int] = defaultdict(int)
        self._gauges: dict[MetricKey, float] = {}
        self._durations_ms: dict[MetricKey, list[float]] = defaultdict(list)

    def increment(
        self,
        name: str,
        value: int = 1,
        *,
        labels: dict[str, str] | None = None,
    ) -> None:
        """Increment a named counter by `value`."""
        self._counters[_make_key(name, labels)] += value

    def set_gauge(
        self,
        name: str,
        value: float,
        *,
        labels: dict[str, str] | None = None,
    ) -> None:
        """Record current gauge value."""
        self._gauges[_make_key(name, labels)] = value

    def observe_duration_ms(
        self,
        name: str,
        value_ms: float,
        *,
        labels: dict[str, str] | None = None,
    ) -> None:
        """Append a duration sample in milliseconds."""
        self._durations_ms[_make_key(name, labels)].append(value_ms)

    def get_counter(self, name: str, *, labels: dict[str, str] | None = None) -> int:
        """Return current counter total for metric name and optional labels."""
        return self._counters.get(_make_key(name, labels), 0)

    def get_gauge(self, name: str, *, labels: dict[str, str] | None = None) -> float:
        """Return current gauge value for metric name and optional labels."""
        return self._gauges.get(_make_key(name, labels), 0.0)

    def get_durations_ms(
        self, name: str, *, labels: dict[str, str] | None = None
    ) -> tuple[float, ...]:
        """Return recorded millisecond durations for metric name and optional labels."""
        return tuple(self._durations_ms.get(_make_key(name, labels), ()))
