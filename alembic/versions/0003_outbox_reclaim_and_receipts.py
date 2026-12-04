"""Add bounded lease reclaim_count and idempotent processing receipts table.

Revision ID: 0003_outbox_reclaim_receipts
Revises: 0002_outbox_lease_checks
Create Date: 2026-12-04 12:40:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0003_outbox_reclaim_receipts"
down_revision: str | Sequence[str] | None = "0002_outbox_lease_checks"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Add reclaim_count with CHECK constraint and outbox_processing_receipts table."""
    op.add_column(
        "outbox_events",
        sa.Column("reclaim_count", sa.Integer(), server_default=sa.text("0"), nullable=False),
    )
    op.create_check_constraint(
        "reclaim_count_nonneg",
        "outbox_events",
        "reclaim_count >= 0",
    )

    op.create_table(
        "outbox_processing_receipts",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("ingestion_event_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("outbox_event_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("handler_name", sa.String(length=128), nullable=False),
        sa.Column("processed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["ingestion_event_id"],
            ["ingestion_events.id"],
            name="fk_receipts_ingestion_event_id",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["outbox_event_id"],
            ["outbox_events.id"],
            name="fk_receipts_outbox_event_id",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_outbox_processing_receipts"),
        sa.UniqueConstraint(
            "ingestion_event_id",
            name="uq_receipts_ingestion_event_id",
        ),
        sa.UniqueConstraint(
            "outbox_event_id",
            name="uq_receipts_outbox_event_id",
        ),
    )


def downgrade() -> None:
    """Remove outbox_processing_receipts table and reclaim_count column."""
    op.drop_table("outbox_processing_receipts")
    op.drop_constraint("reclaim_count_nonneg", "outbox_events", type_="check")
    op.drop_column("outbox_events", "reclaim_count")
