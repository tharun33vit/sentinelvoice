"""Add conversations aggregate and conversation_state_transitions audit tables.

Revision ID: 0004_conversation_state
Revises: 0003_outbox_reclaim_receipts
Create Date: 2026-12-04 16:35:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0004_conversation_state"
down_revision: str | Sequence[str] | None = "0003_outbox_reclaim_receipts"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_VALID_STATES_SQL = (
    "('created', 'active', 'escalation_pending', 'handed_off', 'completed', 'aborted')"
)


def upgrade() -> None:
    """Create conversations and conversation_state_transitions tables."""
    op.create_table(
        "conversations",
        sa.Column("conversation_id", sa.String(length=128), nullable=False),
        sa.Column("agent_id", sa.String(length=128), nullable=False),
        sa.Column("current_state", sa.String(length=32), nullable=False),
        sa.Column("state_version", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.Column("last_processed_turn_index", sa.Integer(), nullable=True),
        sa.Column("caller_verified", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column(
            "disclosure_provided", sa.Boolean(), server_default=sa.text("false"), nullable=False
        ),
        sa.Column(
            "explicit_confirmation", sa.Boolean(), server_default=sa.text("false"), nullable=False
        ),
        sa.Column(
            "escalation_requested", sa.Boolean(), server_default=sa.text("false"), nullable=False
        ),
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
        sa.CheckConstraint(
            f"current_state IN {_VALID_STATES_SQL}",
            name="state_valid",
        ),
        sa.CheckConstraint("state_version >= 1", name="state_version_pos"),
        sa.CheckConstraint(
            "last_processed_turn_index IS NULL OR last_processed_turn_index >= 0",
            name="turn_index_nonneg",
        ),
        sa.PrimaryKeyConstraint("conversation_id", name="pk_conversations"),
    )
    op.create_index(
        "ix_conversations_current_state",
        "conversations",
        ["current_state"],
        unique=False,
    )
    op.create_index(
        "ix_conversations_updated_at",
        "conversations",
        ["updated_at"],
        unique=False,
    )

    op.create_table(
        "conversation_state_transitions",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("conversation_id", sa.String(length=128), nullable=False),
        sa.Column("previous_state", sa.String(length=32), nullable=True),
        sa.Column("new_state", sa.String(length=32), nullable=False),
        sa.Column("transition_reason_code", sa.String(length=64), nullable=False),
        sa.Column("triggering_event_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("state_version", sa.Integer(), nullable=False),
        sa.Column("turn_index_snapshot", sa.Integer(), nullable=True),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            f"previous_state IS NULL OR previous_state IN {_VALID_STATES_SQL}",
            name="prev_state_valid",
        ),
        sa.CheckConstraint(
            f"new_state IN {_VALID_STATES_SQL}",
            name="new_state_valid",
        ),
        sa.CheckConstraint("state_version >= 1", name="state_version_pos"),
        sa.CheckConstraint(
            "turn_index_snapshot IS NULL OR turn_index_snapshot >= 0",
            name="turn_snapshot_nonneg",
        ),
        sa.ForeignKeyConstraint(
            ["conversation_id"],
            ["conversations.conversation_id"],
            name="fk_conv_transitions_conv_id",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_conversation_state_transitions"),
        sa.UniqueConstraint(
            "conversation_id",
            "state_version",
            name="uq_conv_transitions_conv_version",
        ),
        sa.UniqueConstraint(
            "triggering_event_id",
            name="uq_conv_transitions_trigger_event_id",
        ),
    )
    op.create_index(
        "ix_conv_transitions_conv_occurred",
        "conversation_state_transitions",
        ["conversation_id", "occurred_at"],
        unique=False,
    )


def downgrade() -> None:
    """Drop conversation_state_transitions and conversations tables."""
    op.drop_index("ix_conv_transitions_conv_occurred", table_name="conversation_state_transitions")
    op.drop_table("conversation_state_transitions")

    op.drop_index("ix_conversations_updated_at", table_name="conversations")
    op.drop_index("ix_conversations_current_state", table_name="conversations")
    op.drop_table("conversations")
