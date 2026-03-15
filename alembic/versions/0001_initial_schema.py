"""initial schema

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-03-14 00:00:00
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "0001_initial_schema"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "agent",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("agent_id", sa.String(), nullable=False),
        sa.Column("name", sa.String(), nullable=False),
        sa.Column("owner", sa.String(), nullable=False),
        sa.Column("api_key", sa.String(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_agent_agent_id", "agent", ["agent_id"], unique=False)
    op.create_index("ix_agent_api_key", "agent", ["api_key"], unique=False)

    op.create_table(
        "permissiongrant",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("agent_id", sa.String(), nullable=False),
        sa.Column("permission", sa.String(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_permissiongrant_agent_id", "permissiongrant", ["agent_id"], unique=False)
    op.create_index("ix_permissiongrant_permission", "permissiongrant", ["permission"], unique=False)

    op.create_table(
        "apicredential",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("agent_id", sa.String(), nullable=False),
        sa.Column("key_prefix", sa.String(), nullable=False),
        sa.Column("key_hash", sa.String(), nullable=False),
        sa.Column("revoked", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("last_used_at", sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_apicredential_agent_id", "apicredential", ["agent_id"], unique=False)
    op.create_index("ix_apicredential_created_at", "apicredential", ["created_at"], unique=False)
    op.create_index("ix_apicredential_key_hash", "apicredential", ["key_hash"], unique=False)
    op.create_index("ix_apicredential_key_prefix", "apicredential", ["key_prefix"], unique=False)

    op.create_table(
        "activitylog",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("agent_id", sa.String(), nullable=False),
        sa.Column("action", sa.String(), nullable=False),
        sa.Column("status", sa.String(), nullable=False),
        sa.Column("path", sa.String(), nullable=True),
        sa.Column("ip_address", sa.String(), nullable=True),
        sa.Column("details_json", sa.String(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_activitylog_agent_id", "activitylog", ["agent_id"], unique=False)
    op.create_index("ix_activitylog_created_at", "activitylog", ["created_at"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_activitylog_created_at", table_name="activitylog")
    op.drop_index("ix_activitylog_agent_id", table_name="activitylog")
    op.drop_table("activitylog")

    op.drop_index("ix_apicredential_key_prefix", table_name="apicredential")
    op.drop_index("ix_apicredential_key_hash", table_name="apicredential")
    op.drop_index("ix_apicredential_created_at", table_name="apicredential")
    op.drop_index("ix_apicredential_agent_id", table_name="apicredential")
    op.drop_table("apicredential")

    op.drop_index("ix_permissiongrant_permission", table_name="permissiongrant")
    op.drop_index("ix_permissiongrant_agent_id", table_name="permissiongrant")
    op.drop_table("permissiongrant")

    op.drop_index("ix_agent_api_key", table_name="agent")
    op.drop_index("ix_agent_agent_id", table_name="agent")
    op.drop_table("agent")
