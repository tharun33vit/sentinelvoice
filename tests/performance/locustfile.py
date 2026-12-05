"""Locust synthetic load-test scenarios for SentinelVoice ingestion API."""

from __future__ import annotations

import os
from datetime import UTC, datetime
from uuid import uuid4

from locust import HttpUser, between, task


def _build_synthetic_event(
    *, conversation_id: str, turn_index: int, event_type: str
) -> dict[str, object]:
    """Build a strictly synthetic conversation payload conforming to POST /v1/events."""
    now_iso = datetime.now(UTC).isoformat()
    return {
        "source_system": "locust-synthetic-bench",
        "conversation_id": conversation_id,
        "agent_id": "voice-agent-bench-01",
        "event_type": event_type,
        "occurred_at": now_iso,
        "turns": [
            {
                "turn_index": turn_index,
                "speaker": "caller" if turn_index % 2 == 0 else "agent",
                "text": (f"Synthetic verification utterance turn {turn_index} for load testing."),
                "timestamp_utc": now_iso,
            }
        ],
        "metadata": {
            "channel": "synthetic-voice",
            "benchmark": True,
        },
    }


class SentinelVoiceIngestionUser(HttpUser):
    """Simulates synthetic voice ingestion traffic against /v1/events and /healthz."""

    wait_time = between(0.05, 0.25)

    def on_start(self) -> None:
        self._bearer_token = os.environ.get("SENTINELVOICE_API_BEARER_TOKEN", "").strip()
        self._conversation_id = f"bench-locust-{uuid4().hex[:12]}"
        self._turn_index = 0

    def _headers(self, idempotency_key: str) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "X-Idempotency-Key": idempotency_key,
        }
        if self._bearer_token:
            headers["Authorization"] = f"Bearer {self._bearer_token}"
        return headers

    @task(8)
    def ingest_conversation_turn(self) -> None:
        """Submit synthetic conversation.started or conversation.turn event."""
        event_type = "conversation.started" if self._turn_index == 0 else "conversation.turn"
        payload = _build_synthetic_event(
            conversation_id=self._conversation_id,
            turn_index=self._turn_index,
            event_type=event_type,
        )
        idem_key = f"{self._conversation_id}-t{self._turn_index}-{uuid4().hex[:8]}"
        self._turn_index += 1
        with self.client.post(
            "/v1/events",
            json=payload,
            headers=self._headers(idem_key),
            name="/v1/events",
            catch_response=True,
        ) as resp:
            if resp.status_code not in (200, 202):
                resp.failure(f"Unexpected status {resp.status_code}")

    @task(1)
    def check_health(self) -> None:
        """Probe lightweight liveness endpoint."""
        self.client.get("/healthz", name="/healthz")

    @task(1)
    def check_readiness(self) -> None:
        """Probe PostgreSQL and outbox worker readiness endpoint."""
        self.client.get("/readyz", name="/readyz")
