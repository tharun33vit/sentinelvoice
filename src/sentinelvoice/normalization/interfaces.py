"""Contracts for Module 3: Event Normalization."""

from datetime import datetime
from typing import Protocol
from uuid import UUID

from sentinelvoice.domain.models import NormalizedConversationEvent
from sentinelvoice.ingestion.interfaces import RawConversationPayload


class EventNormalizerProtocol(Protocol):
    """Pure, deterministic normalizer transforming raw input to canonical domain events."""

    def compute_canonical_digest(self, raw: RawConversationPayload) -> str:
        """Compute deterministic SHA-256 hex digest of a canonical representation."""
        ...

    def normalize(
        self,
        *,
        event_id: UUID,
        idempotency_key: str,
        payload_digest: str,
        received_at_utc: datetime,
        raw: RawConversationPayload,
    ) -> NormalizedConversationEvent:
        """Apply Unicode NFC normalization, control-char handling, and turn ordering."""
        ...
