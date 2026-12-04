"""Initial ingestion_events and outbox_events tables.

Revision ID: 0001_initial_ingestion
Revises:
Create Date: 2026-12-04 11:00:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0001_initial_ingestion"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Create ingestion_events and outbox_events tables with constraints and indexes."""
    op.create_table(
        "ingestion_events",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("source_system", sa.String(length=128), nullable=False),
        sa.Column("idempotency_key", sa.String(length=256), nullable=False),
        sa.Column("conversation_id", sa.String(length=128), nullable=False),
        sa.Column("agent_id", sa.String(length=128), nullable=False),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("payload", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("payload_digest", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name="pk_ingestion_events"),
        sa.UniqueConstraint(
            "source_system",
            "idempotency_key",
            name="uq_ingestion_events_source_idempotency",
        ),
    )
    op.create_index(
        "ix_ingestion_events_conversation_id",
        "ingestion_events",
        ["conversation_id"],
        unique=False,
    )
    op.create_index(
        "ix_ingestion_events_status_created_at",
        "ingestion_events",
        ["status", "created_at"],
        unique=False,
    )
    op.create_index(
        "ix_ingestion_events_occurred_at",
        "ingestion_events",
        ["occurred_at"],
        unique=False,
    )
    op.create_index(
        "ix_ingestion_events_received_at",
        "ingestion_events",
        ["received_at"],
        unique=False,
    )

    op.create_table(
        "outbox_events",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("ingestion_event_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("payload", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("attempt_count", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("processed_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["ingestion_event_id"],
            ["ingestion_events.id"],
            name="fk_outbox_events_ingestion_event_id_ingestion_events",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_outbox_events"),
        sa.UniqueConstraint(
            "ingestion_event_id",
            name="uq_outbox_events_ingestion_event_id",
        ),
    )
    op.create_index(
        "ix_outbox_events_pending_lookup",
        "outbox_events",
        ["status", "next_attempt_at", "created_at"],
        unique=False,
    )


def downgrade() -> None:
    """Drop outbox_events and ingestion_events tables cleanly."""
    op.drop_index("ix_outbox_events_pending_lookup", table_name="outbox_events")
    op.drop_table("outbox_events")

    op.drop_index("ix_ingestion_events_received_at", table_name="ingestion_events")
    op.drop_index("ix_ingestion_events_occurred_at", table_name="ingestion_events")
    op.drop_index("ix_ingestion_events_status_created_at", table_name="ingestion_events")
    op.drop_index("ix_ingestion_events_conversation_id", table_name="ingestion_events")
    op.drop_table("ingestion_events")
