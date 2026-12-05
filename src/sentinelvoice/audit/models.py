"""Typed, immutable audit event and tamper-evident verification domain models."""

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator


class AuditEventCategory(StrEnum):
    """Meaningful security and operational audit event categories."""

    INGESTION_ACCEPTED = "INGESTION_ACCEPTED"
    INGESTION_REJECTED = "INGESTION_REJECTED"
    POLICY_EVALUATED = "POLICY_EVALUATED"
    ACTION_ALLOWED = "ACTION_ALLOWED"
    ACTION_BLOCKED = "ACTION_BLOCKED"
    ACTION_ESCALATED = "ACTION_ESCALATED"
    CONFIRMATION_REQUIRED = "CONFIRMATION_REQUIRED"
    CONVERSATION_STATE_CHANGED = "CONVERSATION_STATE_CHANGED"
    CONVERSATION_HANDED_OFF = "CONVERSATION_HANDED_OFF"
    CONVERSATION_COMPLETED = "CONVERSATION_COMPLETED"
    OUTBOX_RETRY = "OUTBOX_RETRY"
    OUTBOX_DEAD_LETTER = "OUTBOX_DEAD_LETTER"
    INVARIANT_VIOLATION = "INVARIANT_VIOLATION"


class AuditActorType(StrEnum):
    """Enumerated actors responsible for audited decisions and state transitions."""

    EXTERNAL_SYSTEM = "external_system"
    INGESTION_GATEWAY = "ingestion_gateway"
    POLICY_ENGINE = "policy_engine"
    INVARIANT_ENGINE = "invariant_engine"
    OUTBOX_WORKER = "outbox_worker"
    AUTHORIZED_OPERATOR = "authorized_operator"
    VOICE_AGENT = "voice_agent"
    CALLER = "caller"
    AUDIT_SYSTEM = "audit_system"


class AuditChainFailureReason(StrEnum):
    """Enumerated deterministic causes of audit hash-chain verification failure."""

    ANCHOR_HASH_MISMATCH = "ANCHOR_HASH_MISMATCH"
    SEQUENCE_GAP = "SEQUENCE_GAP"
    DUPLICATE_SEQUENCE = "DUPLICATE_SEQUENCE"
    SEQUENCE_OUT_OF_ORDER = "SEQUENCE_OUT_OF_ORDER"
    PREVIOUS_HASH_MISMATCH = "PREVIOUS_HASH_MISMATCH"
    PAYLOAD_DIGEST_MISMATCH = "PAYLOAD_DIGEST_MISMATCH"
    RECORD_HASH_MISMATCH = "RECORD_HASH_MISMATCH"
    INVALID_RECORD_DATA = "INVALID_RECORD_DATA"
    TRAILING_RECORDS_MISSING = "TRAILING_RECORDS_MISSING"
    CHAIN_HEAD_MISMATCH = "CHAIN_HEAD_MISMATCH"


def _ensure_utc(dt: datetime, *, field_name: str) -> datetime:
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError(f"{field_name} must be timezone-aware.")
    return dt.astimezone(UTC)


class AuditEntryInput(BaseModel):
    """Normalized application-layer input prior to sanitization and hash chaining."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    audit_id: UUID | None = None
    event_id: UUID
    conversation_id: str | None = Field(default=None, min_length=1, max_length=128)
    ingestion_event_id: UUID | None = None
    outbox_event_id: UUID | None = None
    event_type: AuditEventCategory
    actor_type: AuditActorType
    actor_reference: str = Field(min_length=1, max_length=128)
    action_category: str | None = Field(default=None, min_length=1, max_length=64)
    decision_outcome: str | None = Field(default=None, min_length=1, max_length=64)
    policy_version: str | None = Field(default=None, pattern=r"^v\d+\.\d+\.\d+$")
    policy_set_digest: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    reason_code: str = Field(min_length=1, max_length=64)
    structured_evidence: dict[str, Any] = Field(default_factory=dict)
    occurred_at: datetime
    recorded_at: datetime | None = None
    correlation_id: str = Field(min_length=1, max_length=128)
    idempotency_key: str = Field(min_length=1, max_length=256)

    @field_validator("occurred_at")
    @classmethod
    def validate_occurred_at(cls, value: datetime) -> datetime:
        """Require timezone-aware timestamp and normalize to UTC."""
        return _ensure_utc(value, field_name="occurred_at")

    @field_validator("recorded_at")
    @classmethod
    def validate_recorded_at(cls, value: datetime | None) -> datetime | None:
        """Require timezone-aware recorded_at timestamp when supplied."""
        if value is None:
            return None
        return _ensure_utc(value, field_name="recorded_at")


class DurableAuditRecord(BaseModel):
    """Immutable persisted audit record linked into the PostgreSQL SHA-256 hash chain."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    audit_id: UUID
    chain_sequence: int = Field(ge=1)
    event_id: UUID
    conversation_id: str | None = Field(default=None, min_length=1, max_length=128)
    ingestion_event_id: UUID | None = None
    outbox_event_id: UUID | None = None
    event_type: AuditEventCategory
    actor_type: AuditActorType
    actor_reference: str = Field(min_length=1, max_length=128)
    action_category: str | None = Field(default=None, min_length=1, max_length=64)
    decision_outcome: str | None = Field(default=None, min_length=1, max_length=64)
    policy_version: str | None = Field(default=None, pattern=r"^v\d+\.\d+\.\d+$")
    policy_set_digest: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    reason_code: str = Field(min_length=1, max_length=64)
    structured_evidence: dict[str, Any] = Field(default_factory=dict)
    occurred_at: datetime
    recorded_at: datetime
    correlation_id: str = Field(min_length=1, max_length=128)
    idempotency_key: str = Field(min_length=1, max_length=256)
    canonical_payload_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    previous_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    record_hash: str = Field(pattern=r"^[a-f0-9]{64}$")

    @field_validator("occurred_at", "recorded_at")
    @classmethod
    def validate_timestamps_utc(cls, value: datetime) -> datetime:
        """Normalize stored audit timestamps strictly to UTC."""
        return _ensure_utc(value, field_name="timestamp")


class AuditWriteResult(BaseModel):
    """Outcome of appending an audit record idempotently."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    record: DurableAuditRecord
    deduplicated: bool


class AuditChainInvalidEntry(BaseModel):
    """Sanitized description of the first integrity failure in an audit chain."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    audit_id: UUID | None = None
    chain_sequence: int | None = Field(default=None, ge=1)
    reason_code: AuditChainFailureReason
    detail: str = Field(min_length=1, max_length=256)


class AuditChainVerificationReport(BaseModel):
    """Sanitized report returned after verifying all or part of the audit hash chain."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    valid: bool
    checked_records: int = Field(ge=0)
    start_sequence: int | None = Field(default=None, ge=1)
    end_sequence: int | None = Field(default=None, ge=1)
    expected_anchor_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    latest_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    first_invalid: AuditChainInvalidEntry | None = None
    verified_at: datetime


class AuditChainHeadState(BaseModel):
    """Persisted global audit chain head metadata used to detect trailing tampering."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    chain_id: str = Field(min_length=1, max_length=32)
    head_sequence: int = Field(ge=0)
    head_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
