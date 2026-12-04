"""Contracts for Module 2: Event Ingestion."""

from datetime import datetime
from typing import Protocol

from pydantic import BaseModel, ConfigDict, Field, field_validator

from sentinelvoice.domain.models import (
    EventType,
    IngestionReceipt,
    ScalarMetadataValue,
    SpeakerRole,
)


class RawTurnInput(BaseModel):
    """Untrusted raw conversation turn received at API ingress."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    turn_index: int = Field(ge=0)
    speaker: SpeakerRole
    text: str = Field(min_length=1, max_length=8192)
    timestamp_utc: datetime

    @field_validator("timestamp_utc")
    @classmethod
    def require_timezone_aware(cls, value: datetime) -> datetime:
        """Reject ambiguous naive timestamps without timezone offset."""
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timestamp_utc must be timezone-aware (include offset or 'Z').")
        return value


class RawConversationPayload(BaseModel):
    """Untrusted event body accepted by POST /v1/events."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    source_system: str = Field(min_length=1, max_length=128)
    conversation_id: str = Field(min_length=1, max_length=128)
    agent_id: str = Field(min_length=1, max_length=128)
    event_type: EventType
    occurred_at: datetime
    turns: tuple[RawTurnInput, ...] = Field(min_length=1)
    metadata: dict[str, ScalarMetadataValue] = Field(default_factory=dict, max_length=32)

    @field_validator("occurred_at")
    @classmethod
    def require_timezone_aware(cls, value: datetime) -> datetime:
        """Reject ambiguous naive timestamps without timezone offset."""
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("occurred_at must be timezone-aware (include offset or 'Z').")
        return value

    @field_validator("metadata")
    @classmethod
    def validate_metadata_bounds(
        cls, value: dict[str, ScalarMetadataValue]
    ) -> dict[str, ScalarMetadataValue]:
        """Enforce key/value length bounds on scalar metadata."""
        for key, item in value.items():
            if not 1 <= len(key) <= 64:
                raise ValueError("metadata keys must be between 1 and 64 characters.")
            if isinstance(item, str) and len(item) > 512:
                raise ValueError("metadata string values must not exceed 512 characters.")
        return value


class EventIngestionProtocol(Protocol):
    """Interface for idempotent, durable event acceptance."""

    async def ingest(
        self,
        *,
        idempotency_key: str,
        payload: RawConversationPayload,
    ) -> IngestionReceipt:
        """Validate, normalize, digest, and durably persist event + outbox atomically."""
        ...


__all__ = [
    "EventIngestionProtocol",
    "IngestionReceipt",
    "RawConversationPayload",
    "RawTurnInput",
]
