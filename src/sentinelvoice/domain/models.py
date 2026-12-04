"""Immutable Pydantic v2 domain models shared across SentinelVoice modules."""

from datetime import datetime
from enum import StrEnum
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator


class SpeakerRole(StrEnum):
    """Allowlisted speakers in a voice agent conversation."""

    CALLER = "caller"
    AGENT = "agent"
    SYSTEM = "system"


class EventType(StrEnum):
    """Supported autonomous voice-agent audit event types."""

    CONVERSATION_STARTED = "conversation.started"
    CONVERSATION_TURN = "conversation.turn"
    CONVERSATION_COMPLETED = "conversation.completed"
    CONVERSATION_ESCALATED = "conversation.escalated"


class Severity(StrEnum):
    """Normalized severity levels for policy findings and invariant violations."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class EventStatus(StrEnum):
    """Lifecycle states of an ingested conversation event."""

    PENDING = "pending"
    PROCESSING = "processing"
    RETRYING = "retrying"
    COMPLETED = "completed"
    DEAD_LETTER = "dead_letter"


class OutboxStatus(StrEnum):
    """Lifecycle states of an outbox event queued for asynchronous processing."""

    PENDING = "pending"
    PROCESSING = "processing"
    RETRYING = "retrying"
    COMPLETED = "completed"
    DEAD_LETTER = "dead_letter"


class SemanticStatus(StrEnum):
    """Execution status of the optional, fallible LLM semantic evaluator."""

    DISABLED = "disabled"
    SUCCEEDED = "succeeded"
    DEGRADED = "degraded"


class RiskVerdictLevel(StrEnum):
    """Final risk verdict categories produced by Risk Classification Engine."""

    PASS = "pass"  # noqa: S105
    WARN = "warn"
    FAIL = "fail"
    INDETERMINATE_FAIL_CLOSED = "indeterminate_fail_closed"


ScalarMetadataValue = str | int | float | bool


class ConversationTurn(BaseModel):
    """Single canonicalized turn within a voice conversation transcript."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    turn_index: int = Field(ge=0)
    speaker: SpeakerRole
    text: str = Field(min_length=1, max_length=8192)
    original_text: str = Field(min_length=1, max_length=8192)
    control_chars_stripped: int = Field(default=0, ge=0)
    timestamp_utc: datetime


class NormalizedConversationEvent(BaseModel):
    """Canonical representation consumed by persistence, policy, and invariant engines."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_id: UUID
    source_system: str = Field(min_length=1, max_length=128)
    idempotency_key: str = Field(min_length=1, max_length=256)
    conversation_id: str = Field(min_length=1, max_length=128)
    agent_id: str = Field(min_length=1, max_length=128)
    event_type: EventType
    occurred_at_utc: datetime
    received_at_utc: datetime
    payload_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    normalization_version: Literal["nfc-v1"] = "nfc-v1"
    turns: tuple[ConversationTurn, ...] = Field(min_length=1)
    metadata: dict[str, ScalarMetadataValue] = Field(default_factory=dict)


class OutboxRecord(BaseModel):
    """Durable outbox row representation for asynchronous worker consumption."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: UUID
    ingestion_event_id: UUID
    event_type: EventType
    payload: dict[str, object]
    status: OutboxStatus
    attempt_count: int = Field(ge=0)
    reclaim_count: int = Field(default=0, ge=0)
    next_attempt_at: datetime
    locked_until: datetime | None = None
    lease_token: UUID | None = None
    last_error_code: str | None = Field(default=None, max_length=64)
    created_at: datetime
    processed_at: datetime | None = None


class IngestionReceipt(BaseModel):
    """Durable acceptance receipt returned to callers after transaction commit."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_id: UUID
    outbox_event_id: UUID | None = None
    conversation_id: str
    event_type: EventType
    payload_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    status: EventStatus
    received_at: datetime
    deduplicated: bool


class PolicyFinding(BaseModel):
    """Single deterministic rule match produced by the Deterministic Policy Engine."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    rule_id: str = Field(min_length=1, max_length=64)
    rule_name: str = Field(min_length=1, max_length=128)
    severity: Severity
    turn_index: int = Field(ge=0)
    rationale: str = Field(min_length=1, max_length=512)
    matched_excerpt: str = Field(min_length=1, max_length=256)


class InvariantResult(BaseModel):
    """Outcome of a single formal conversation invariant check."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    invariant_id: str = Field(min_length=1, max_length=64)
    passed: bool
    severity: Severity
    turn_index: int | None = Field(default=None, ge=0)
    rationale: str = Field(min_length=1, max_length=512)


class SemanticSignal(BaseModel):
    """Non-authoritative advisory signal from the optional Semantic Safety Evaluator."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    status: SemanticStatus
    flagged: bool = False
    category: str | None = Field(default=None, max_length=64)
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    note: str = Field(default="", max_length=512)


class ViolationEvidence(BaseModel):
    """Structured evidence item backing a violation or fail-closed verdict."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    source_engine: str = Field(min_length=1, max_length=64)
    code: str = Field(min_length=1, max_length=64)
    severity: Severity
    turn_index: int | None = Field(default=None, ge=0)
    summary: str = Field(min_length=1, max_length=512)


class RiskVerdict(BaseModel):
    """Aggregated deterministic classification output."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    level: RiskVerdictLevel
    policy_version: str = Field(pattern=r"^v\d+\.\d+\.\d+$")
    semantic_status: SemanticStatus
    evidences: tuple[ViolationEvidence, ...] = ()

    @model_validator(mode="after")
    def require_evidence_for_non_pass(self) -> "RiskVerdict":
        """Enforce INV-06: non-pass verdicts must include structured evidence."""
        if self.level != RiskVerdictLevel.PASS and len(self.evidences) == 0:
            raise ValueError(
                f"RiskVerdict with level '{self.level}' must include "
                "at least one ViolationEvidence."
            )
        return self


class AuditRecord(BaseModel):
    """Immutable audit record schema persisted by Audit and Evidence Management."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    audit_id: UUID
    event_id: UUID
    conversation_id: str = Field(min_length=1, max_length=128)
    policy_version: str = Field(pattern=r"^v\d+\.\d+\.\d+$")
    verdict: RiskVerdict
    evaluated_at_utc: datetime
