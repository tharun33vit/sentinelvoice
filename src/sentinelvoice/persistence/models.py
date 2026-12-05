"""SQLAlchemy 2 asynchronous ORM models for PostgreSQL 16 persistence."""

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    MetaData,
    String,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

POSTGRES_NAMING_CONVENTION: dict[str, str] = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}

_VALID_STATUS_SQL = "status IN ('pending', 'processing', 'retrying', 'completed', 'dead_letter')"
_VALID_EVENT_TYPE_SQL = (
    "event_type IN ("
    "'conversation.started', "
    "'conversation.turn', "
    "'conversation.completed', "
    "'conversation.escalated'"
    ")"
)
_VALID_CONVERSATION_STATE_LIST = (
    "('created', 'active', 'escalation_pending', 'handed_off', 'completed', 'aborted')"
)
_VALID_CONVERSATION_STATE_SQL = f"current_state IN {_VALID_CONVERSATION_STATE_LIST}"
_VALID_AUDIT_EVENT_TYPES_SQL = (
    "event_type IN ("
    "'INGESTION_ACCEPTED', 'INGESTION_REJECTED', 'POLICY_EVALUATED', "
    "'ACTION_ALLOWED', 'ACTION_BLOCKED', 'ACTION_ESCALATED', 'CONFIRMATION_REQUIRED', "
    "'CONVERSATION_STATE_CHANGED', 'CONVERSATION_HANDED_OFF', 'CONVERSATION_COMPLETED', "
    "'OUTBOX_RETRY', 'OUTBOX_DEAD_LETTER', 'INVARIANT_VIOLATION'"
    ")"
)
_VALID_AUDIT_ACTOR_TYPES_SQL = (
    "actor_type IN ("
    "'external_system', 'ingestion_gateway', 'policy_engine', 'invariant_engine', "
    "'outbox_worker', 'authorized_operator', 'voice_agent', 'caller', 'audit_system'"
    ")"
)


class Base(DeclarativeBase):
    """Declarative base with deterministic constraint naming conventions."""

    metadata = MetaData(naming_convention=POSTGRES_NAMING_CONVENTION)


class IngestionEventORM(Base):
    """Durable write-ahead log of accepted voice-agent conversation events."""

    __tablename__ = "ingestion_events"

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    source_system: Mapped[str] = mapped_column(String(128), nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(256), nullable=False)
    conversation_id: Mapped[str] = mapped_column(String(128), nullable=False)
    agent_id: Mapped[str] = mapped_column(String(128), nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    payload_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    __table_args__ = (
        UniqueConstraint(
            "source_system",
            "idempotency_key",
            name="uq_ingestion_events_source_idempotency",
        ),
        CheckConstraint(_VALID_STATUS_SQL, name="status_valid"),
        CheckConstraint(_VALID_EVENT_TYPE_SQL, name="event_type_valid"),
        CheckConstraint("char_length(payload_digest) = 64", name="payload_digest_len"),
        Index("ix_ingestion_events_conversation_id", "conversation_id"),
        Index("ix_ingestion_events_status_created_at", "status", "created_at"),
        Index("ix_ingestion_events_occurred_at", "occurred_at"),
        Index("ix_ingestion_events_received_at", "received_at"),
    )


class OutboxEventORM(Base):
    """Transactional outbox record guaranteeing durable asynchronous dispatch."""

    __tablename__ = "outbox_events"

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    ingestion_event_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("ingestion_events.id", ondelete="RESTRICT"),
        nullable=False,
    )
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    reclaim_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    next_attempt_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    lease_token: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    last_error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    processed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        UniqueConstraint(
            "ingestion_event_id",
            name="uq_outbox_events_ingestion_event_id",
        ),
        CheckConstraint("attempt_count >= 0", name="attempt_count_nonneg"),
        CheckConstraint("reclaim_count >= 0", name="reclaim_count_nonneg"),
        CheckConstraint(_VALID_STATUS_SQL, name="status_valid"),
        CheckConstraint(_VALID_EVENT_TYPE_SQL, name="event_type_valid"),
        CheckConstraint(
            "(status = 'processing' AND locked_until IS NOT NULL AND lease_token IS NOT NULL) "
            "OR (status <> 'processing' AND locked_until IS NULL AND lease_token IS NULL)",
            name="lease_consistency",
        ),
        Index("ix_outbox_events_pending_lookup", "status", "next_attempt_at", "created_at"),
        Index(
            "ix_outbox_events_processing_lease",
            "locked_until",
            "created_at",
            postgresql_where=text("status = 'processing'"),
        ),
    )


class OutboxProcessingReceiptORM(Base):
    """Idempotency receipt ensuring at-least-once delivery yields single durable side effects."""

    __tablename__ = "outbox_processing_receipts"

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    ingestion_event_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey(
            "ingestion_events.id",
            name="fk_receipts_ingestion_event_id",
            ondelete="RESTRICT",
        ),
        nullable=False,
    )
    outbox_event_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey(
            "outbox_events.id",
            name="fk_receipts_outbox_event_id",
            ondelete="RESTRICT",
        ),
        nullable=False,
    )
    handler_name: Mapped[str] = mapped_column(String(128), nullable=False)
    processed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    __table_args__ = (
        UniqueConstraint(
            "ingestion_event_id",
            name="uq_receipts_ingestion_event_id",
        ),
        UniqueConstraint(
            "outbox_event_id",
            name="uq_receipts_outbox_event_id",
        ),
    )


class ConversationORM(Base):
    """Persistent conversation aggregate with optimistic state_version concurrency."""

    __tablename__ = "conversations"

    conversation_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    agent_id: Mapped[str] = mapped_column(String(128), nullable=False)
    current_state: Mapped[str] = mapped_column(String(32), nullable=False)
    state_version: Mapped[int] = mapped_column(Integer, nullable=False, server_default="1")
    last_processed_turn_index: Mapped[int | None] = mapped_column(Integer, nullable=True)
    caller_verified: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="false")
    disclosure_provided: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default="false"
    )
    explicit_confirmation: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default="false"
    )
    escalation_requested: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default="false"
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    __table_args__ = (
        CheckConstraint(_VALID_CONVERSATION_STATE_SQL, name="state_valid"),
        CheckConstraint("state_version >= 1", name="state_version_pos"),
        CheckConstraint(
            "last_processed_turn_index IS NULL OR last_processed_turn_index >= 0",
            name="turn_index_nonneg",
        ),
        Index("ix_conversations_current_state", "current_state"),
        Index("ix_conversations_updated_at", "updated_at"),
    )


class ConversationStateTransitionORM(Base):
    """Immutable audit trail of conversation lifecycle transitions."""

    __tablename__ = "conversation_state_transitions"

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    conversation_id: Mapped[str] = mapped_column(
        String(128),
        ForeignKey(
            "conversations.conversation_id",
            name="fk_conv_transitions_conv_id",
            ondelete="RESTRICT",
        ),
        nullable=False,
    )
    previous_state: Mapped[str | None] = mapped_column(String(32), nullable=True)
    new_state: Mapped[str] = mapped_column(String(32), nullable=False)
    transition_reason_code: Mapped[str] = mapped_column(String(64), nullable=False)
    triggering_event_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    state_version: Mapped[int] = mapped_column(Integer, nullable=False)
    turn_index_snapshot: Mapped[int | None] = mapped_column(Integer, nullable=True)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    __table_args__ = (
        UniqueConstraint(
            "conversation_id",
            "state_version",
            name="uq_conv_transitions_conv_version",
        ),
        UniqueConstraint(
            "triggering_event_id",
            name="uq_conv_transitions_trigger_event_id",
        ),
        CheckConstraint(
            f"previous_state IS NULL OR previous_state IN {_VALID_CONVERSATION_STATE_LIST}",
            name="prev_state_valid",
        ),
        CheckConstraint(
            f"new_state IN {_VALID_CONVERSATION_STATE_LIST}",
            name="new_state_valid",
        ),
        CheckConstraint("state_version >= 1", name="state_version_pos"),
        CheckConstraint(
            "turn_index_snapshot IS NULL OR turn_index_snapshot >= 0",
            name="turn_snapshot_nonneg",
        ),
        Index("ix_conv_transitions_conv_occurred", "conversation_id", "occurred_at"),
    )


class AuditChainHeadORM(Base):
    """Row-locked singleton chain anchor serializing tamper-evident audit appends."""

    __tablename__ = "audit_chain_head"

    chain_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    head_sequence: Mapped[int] = mapped_column(BigInteger, nullable=False, server_default="0")
    head_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    __table_args__ = (
        CheckConstraint("head_sequence >= 0", name="head_seq_nonneg"),
        CheckConstraint("char_length(head_hash) = 64", name="head_hash_len"),
    )


class AuditRecordORM(Base):
    """Append-only, hash-chained durable audit ledger for security and lifecycle events."""

    __tablename__ = "audit_records"

    audit_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    chain_sequence: Mapped[int] = mapped_column(BigInteger, nullable=False)
    event_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    conversation_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    ingestion_event_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey(
            "ingestion_events.id",
            name="fk_audit_ingestion_event_id",
            ondelete="RESTRICT",
        ),
        nullable=True,
    )
    outbox_event_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey(
            "outbox_events.id",
            name="fk_audit_outbox_event_id",
            ondelete="RESTRICT",
        ),
        nullable=True,
    )
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    actor_type: Mapped[str] = mapped_column(String(32), nullable=False)
    actor_reference: Mapped[str] = mapped_column(String(128), nullable=False)
    action_category: Mapped[str | None] = mapped_column(String(64), nullable=True)
    decision_outcome: Mapped[str | None] = mapped_column(String(64), nullable=True)
    policy_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    policy_set_digest: Mapped[str | None] = mapped_column(String(64), nullable=True)
    reason_code: Mapped[str] = mapped_column(String(64), nullable=False)
    structured_evidence: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    correlation_id: Mapped[str] = mapped_column(String(128), nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(256), nullable=False)
    canonical_payload_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    previous_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    record_hash: Mapped[str] = mapped_column(String(64), nullable=False)

    __table_args__ = (
        UniqueConstraint("chain_sequence", name="uq_audit_records_chain_sequence"),
        UniqueConstraint("idempotency_key", name="uq_audit_records_idempotency_key"),
        UniqueConstraint("record_hash", name="uq_audit_records_record_hash"),
        CheckConstraint("chain_sequence >= 1", name="chain_seq_pos"),
        CheckConstraint(_VALID_AUDIT_EVENT_TYPES_SQL, name="event_type_valid"),
        CheckConstraint(_VALID_AUDIT_ACTOR_TYPES_SQL, name="actor_type_valid"),
        CheckConstraint(
            "policy_set_digest IS NULL OR char_length(policy_set_digest) = 64",
            name="policy_digest_len",
        ),
        CheckConstraint("char_length(canonical_payload_digest) = 64", name="payload_digest_len"),
        CheckConstraint("char_length(previous_hash) = 64", name="prev_hash_len"),
        CheckConstraint("char_length(record_hash) = 64", name="record_hash_len"),
        Index("ix_audit_records_conv_seq", "conversation_id", "chain_sequence"),
        Index("ix_audit_records_corr_seq", "correlation_id", "chain_sequence"),
        Index("ix_audit_records_type_recorded", "event_type", "recorded_at"),
        Index("ix_audit_records_event_id", "event_id"),
    )
