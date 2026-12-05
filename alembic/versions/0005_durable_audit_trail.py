"""Add durable hash-chained audit_records and audit_chain_head tables.

Revision ID: 0005_durable_audit_trail
Revises: 0004_conversation_state
Create Date: 2026-12-04 17:05:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0005_durable_audit_trail"
down_revision: str | Sequence[str] | None = "0004_conversation_state"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_VALID_EVENT_TYPES_SQL = (
    "event_type IN ("
    "'INGESTION_ACCEPTED', 'INGESTION_REJECTED', 'POLICY_EVALUATED', "
    "'ACTION_ALLOWED', 'ACTION_BLOCKED', 'ACTION_ESCALATED', 'CONFIRMATION_REQUIRED', "
    "'CONVERSATION_STATE_CHANGED', 'CONVERSATION_HANDED_OFF', 'CONVERSATION_COMPLETED', "
    "'OUTBOX_RETRY', 'OUTBOX_DEAD_LETTER', 'INVARIANT_VIOLATION'"
    ")"
)
_VALID_ACTOR_TYPES_SQL = (
    "actor_type IN ("
    "'external_system', 'ingestion_gateway', 'policy_engine', 'invariant_engine', "
    "'outbox_worker', 'authorized_operator', 'voice_agent', 'caller', 'audit_system'"
    ")"
)


def upgrade() -> None:
    """Create audit_chain_head anchor table and append-only audit_records ledger."""
    op.create_table(
        "audit_chain_head",
        sa.Column("chain_id", sa.String(length=32), nullable=False),
        sa.Column("head_sequence", sa.BigInteger(), server_default=sa.text("0"), nullable=False),
        sa.Column("head_hash", sa.String(length=64), nullable=False),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint("head_sequence >= 0", name="head_seq_nonneg"),
        sa.CheckConstraint("char_length(head_hash) = 64", name="head_hash_len"),
        sa.PrimaryKeyConstraint("chain_id", name="pk_audit_chain_head"),
    )
    op.execute(
        sa.text(
            "INSERT INTO audit_chain_head (chain_id, head_sequence, head_hash) "
            "VALUES ('global', 0, repeat('0', 64)) ON CONFLICT DO NOTHING"
        )
    )

    op.create_table(
        "audit_records",
        sa.Column("audit_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("chain_sequence", sa.BigInteger(), nullable=False),
        sa.Column("event_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("conversation_id", sa.String(length=128), nullable=True),
        sa.Column("ingestion_event_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("outbox_event_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("actor_type", sa.String(length=32), nullable=False),
        sa.Column("actor_reference", sa.String(length=128), nullable=False),
        sa.Column("action_category", sa.String(length=64), nullable=True),
        sa.Column("decision_outcome", sa.String(length=64), nullable=True),
        sa.Column("policy_version", sa.String(length=32), nullable=True),
        sa.Column("policy_set_digest", sa.String(length=64), nullable=True),
        sa.Column("reason_code", sa.String(length=64), nullable=False),
        sa.Column("structured_evidence", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("correlation_id", sa.String(length=128), nullable=False),
        sa.Column("idempotency_key", sa.String(length=256), nullable=False),
        sa.Column("canonical_payload_digest", sa.String(length=64), nullable=False),
        sa.Column("previous_hash", sa.String(length=64), nullable=False),
        sa.Column("record_hash", sa.String(length=64), nullable=False),
        sa.CheckConstraint("chain_sequence >= 1", name="chain_seq_pos"),
        sa.CheckConstraint(_VALID_EVENT_TYPES_SQL, name="event_type_valid"),
        sa.CheckConstraint(_VALID_ACTOR_TYPES_SQL, name="actor_type_valid"),
        sa.CheckConstraint(
            "policy_set_digest IS NULL OR char_length(policy_set_digest) = 64",
            name="policy_digest_len",
        ),
        sa.CheckConstraint("char_length(canonical_payload_digest) = 64", name="payload_digest_len"),
        sa.CheckConstraint("char_length(previous_hash) = 64", name="prev_hash_len"),
        sa.CheckConstraint("char_length(record_hash) = 64", name="record_hash_len"),
        sa.ForeignKeyConstraint(
            ["ingestion_event_id"],
            ["ingestion_events.id"],
            name="fk_audit_ingestion_event_id",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["outbox_event_id"],
            ["outbox_events.id"],
            name="fk_audit_outbox_event_id",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("audit_id", name="pk_audit_records"),
        sa.UniqueConstraint("chain_sequence", name="uq_audit_records_chain_sequence"),
        sa.UniqueConstraint("idempotency_key", name="uq_audit_records_idempotency_key"),
        sa.UniqueConstraint("record_hash", name="uq_audit_records_record_hash"),
    )
    op.create_index(
        "ix_audit_records_conv_seq",
        "audit_records",
        ["conversation_id", "chain_sequence"],
        unique=False,
    )
    op.create_index(
        "ix_audit_records_corr_seq",
        "audit_records",
        ["correlation_id", "chain_sequence"],
        unique=False,
    )
    op.create_index(
        "ix_audit_records_type_recorded",
        "audit_records",
        ["event_type", "recorded_at"],
        unique=False,
    )
    op.create_index(
        "ix_audit_records_event_id",
        "audit_records",
        ["event_id"],
        unique=False,
    )


def downgrade() -> None:
    """Drop audit_records ledger and audit_chain_head table."""
    op.drop_index("ix_audit_records_event_id", table_name="audit_records")
    op.drop_index("ix_audit_records_type_recorded", table_name="audit_records")
    op.drop_index("ix_audit_records_corr_seq", table_name="audit_records")
    op.drop_index("ix_audit_records_conv_seq", table_name="audit_records")
    op.drop_table("audit_records")
    op.drop_table("audit_chain_head")
