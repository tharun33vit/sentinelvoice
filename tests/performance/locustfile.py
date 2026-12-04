"""Phase 0 Locust harness skeleton (ingestion load scenarios added in Phase 2)."""

from locust import HttpUser, between, task


class SentinelVoiceHealthUser(HttpUser):
    """Minimal Locust user validating Phase 0 liveness endpoint reachability."""

    wait_time = between(0.5, 1.5)

    @task
    def check_health(self) -> None:
        """Probe Phase 0 healthz endpoint."""
        self.client.get("/healthz")
