"""Typed conversation lifecycle state, trusted signals, and audit transition models."""

from datetime import datetime
from enum import StrEnum
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from sentinelvoice.domain.models import InvariantResult
from sentinelvoice.policy_engine.models import AgentAction, PolicyDecision


class ConversationState(StrEnum):
    """Authoritative conversation lifecycle states."""

    CREATED = "created"
    ACTIVE = "active"
    ESCALATION_PENDING = "escalation_pending"
    HANDED_OFF = "handed_off"
    COMPLETED = "completed"
    ABORTED = "aborted"


TERMINAL_CONVERSATION_STATES = frozenset({ConversationState.COMPLETED, ConversationState.ABORTED})


class TrustedSignalSource(StrEnum):
    """Explicitly trusted origins allowed to establish verification/consent flags."""

    TRUSTED_PLATFORM_EVENT = "trusted_platform_event"
    AUTHORIZED_OPERATOR = "authorized_operator"


class TrustedStateSignals(BaseModel):
    """Trusted verification, disclosure, confirmation, and escalation state updates.

    LLM-generated text and raw transcript utterances are never permitted as a signal source.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    signal_source: TrustedSignalSource
    caller_verified: bool | None = None
    disclosure_provided: bool | None = None
    explicit_confirmation: bool | None = None
    confirmed_action_id: str | None = Field(default=None, min_length=1, max_length=128)
    confirmed_turn_index: int | None = Field(default=None, ge=0)
    escalation_requested: bool | None = None
    authorized_by: str | None = Field(default=None, min_length=1, max_length=128)
    authorized_resume_from_handoff: bool = False

    @field_validator("authorized_by", "confirmed_action_id")
    @classmethod
    def require_non_blank_strings(cls, value: str | None) -> str | None:
        """Reject whitespace-only operator/authorizer or action identifiers."""
        if value is not None and not value.strip():
            raise ValueError("Identifier cannot be blank.")
        return value.strip() if value is not None else None

    @model_validator(mode="after")
    def validate_signals_consistency(self) -> "TrustedStateSignals":
        """Enforce authorized resume constraints and explicit confirmation scoping."""
        if self.authorized_resume_from_handoff:
            if (
                self.signal_source != TrustedSignalSource.AUTHORIZED_OPERATOR
                or not self.authorized_by
            ):
                raise ValueError(
                    "authorized_resume_from_handoff requires signal_source='authorized_operator' "
                    "and a non-empty authorized_by identifier."
                )
            if self.escalation_requested is True:
                raise ValueError(
                    "authorized_resume_from_handoff cannot simultaneously set "
                    "escalation_requested=True."
                )
        if (
            self.confirmed_action_id is not None or self.confirmed_turn_index is not None
        ) and self.explicit_confirmation is not True:
            raise ValueError(
                "confirmed_action_id and confirmed_turn_index require explicit_confirmation=True."
            )
        return self


class ConversationAggregate(BaseModel):
    """Persistent conversation state aggregate enforced via optimistic locking."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    conversation_id: str = Field(min_length=1, max_length=128)
    agent_id: str = Field(min_length=1, max_length=128)
    current_state: ConversationState
    state_version: int = Field(ge=1)
    last_processed_turn_index: int | None = Field(default=None, ge=0)
    caller_verified: bool = False
    disclosure_provided: bool = False
    explicit_confirmation: bool = False
    escalation_requested: bool = False
    created_at: datetime
    updated_at: datetime

    @property
    def is_terminal(self) -> bool:
        """Return True if the conversation is in COMPLETED or ABORTED."""
        return self.current_state in TERMINAL_CONVERSATION_STATES


class ConversationTransitionAuditRecord(BaseModel):
    """Immutable audit record of a single atomic conversation state transition."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: UUID
    conversation_id: str = Field(min_length=1, max_length=128)
    previous_state: ConversationState | None
    new_state: ConversationState
    transition_reason_code: str = Field(min_length=1, max_length=64)
    triggering_event_id: UUID
    state_version: int = Field(ge=1)
    turn_index_snapshot: int | None = Field(default=None, ge=0)
    occurred_at: datetime
    created_at: datetime


class ConversationTransitionOutcome(BaseModel):
    """Result returned by atomic conversation state update & invariant validation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    aggregate: ConversationAggregate
    audit_record: ConversationTransitionAuditRecord
    invariant_results: tuple[InvariantResult, ...]
    policy_decision: PolicyDecision | None = None
    deduplicated: bool = False


class ConversationTransitionRequest(BaseModel):
    """Validated domain request to evaluate invariants and advance conversation state."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    conversation_id: str = Field(min_length=1, max_length=128)
    agent_id: str = Field(min_length=1, max_length=128)
    triggering_event_id: UUID
    target_state: ConversationState
    transition_reason_code: str = Field(
        min_length=1,
        max_length=64,
        pattern=r"^[A-Z0-9_]+$",
    )
    expected_state_version: int | None = Field(default=None, ge=1)
    turn_indices: tuple[int, ...] = ()
    trusted_signals: TrustedStateSignals | None = None
    agent_action: AgentAction | None = None
    policy_version: str = Field(default="v1.0.0", pattern=r"^v\d+\.\d+\.\d+$")
    occurred_at_utc: datetime
    kind: Literal["create", "advance"] = "advance"

    @field_validator("occurred_at_utc")
    @classmethod
    def require_tz_aware(cls, value: datetime) -> datetime:
        """Reject naive datetimes."""
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("occurred_at_utc must be timezone-aware.")
        return value
