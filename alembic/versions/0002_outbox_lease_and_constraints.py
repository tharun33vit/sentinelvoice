"""Add outbox processing leases, lease tokens, and database CHECK constraints.

Revision ID: 0002_outbox_lease_checks
Revises: 0001_initial_ingestion
Create Date: 2026-12-04 12:15:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0002_outbox_lease_checks"
down_revision: str | Sequence[str] | None = "0001_initial_ingestion"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_VALID_STATUS_SQL = "status IN ('pending', 'processing', 'retrying', 'completed', 'dead_letter')"
_VALID_EVENT_TYPE_SQL = (
    "event_type IN ("
    "'conversation.started', "
    "'conversation.turn', "
    "'conversation.completed', "
    "'conversation.escalated'"
    ")"
)


def upgrade() -> None:
    """Add lease columns, partial index, and CHECK constraints."""
    op.add_column(
        "outbox_events",
        sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "outbox_events",
        sa.Column("lease_token", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.add_column(
        "outbox_events",
        sa.Column("last_error_code", sa.String(length=64), nullable=True),
    )
    op.create_index(
        "ix_outbox_events_processing_lease",
        "outbox_events",
        ["locked_until", "created_at"],
        unique=False,
        postgresql_where=sa.text("status = 'processing'"),
    )

    op.create_check_constraint(
        "status_valid",
        "ingestion_events",
        _VALID_STATUS_SQL,
    )
    op.create_check_constraint(
        "event_type_valid",
        "ingestion_events",
        _VALID_EVENT_TYPE_SQL,
    )
    op.create_check_constraint(
        "payload_digest_len",
        "ingestion_events",
        "char_length(payload_digest) = 64",
    )

    op.create_check_constraint(
        "attempt_count_nonneg",
        "outbox_events",
        "attempt_count >= 0",
    )
    op.create_check_constraint(
        "status_valid",
        "outbox_events",
        _VALID_STATUS_SQL,
    )
    op.create_check_constraint(
        "event_type_valid",
        "outbox_events",
        _VALID_EVENT_TYPE_SQL,
    )
    op.create_check_constraint(
        "lease_consistency",
        "outbox_events",
        "(status = 'processing' AND locked_until IS NOT NULL AND lease_token IS NOT NULL) "
        "OR (status <> 'processing' AND locked_until IS NULL AND lease_token IS NULL)",
    )


def downgrade() -> None:
    """Remove CHECK constraints, lease partial index, and lease columns."""
    op.drop_constraint("lease_consistency", "outbox_events", type_="check")
    op.drop_constraint("event_type_valid", "outbox_events", type_="check")
    op.drop_constraint("status_valid", "outbox_events", type_="check")
    op.drop_constraint("attempt_count_nonneg", "outbox_events", type_="check")

    op.drop_constraint("payload_digest_len", "ingestion_events", type_="check")
    op.drop_constraint("event_type_valid", "ingestion_events", type_="check")
    op.drop_constraint("status_valid", "ingestion_events", type_="check")

    op.drop_index("ix_outbox_events_processing_lease", table_name="outbox_events")
    op.drop_column("outbox_events", "last_error_code")
    op.drop_column("outbox_events", "lease_token")
    op.drop_column("outbox_events", "locked_until")
