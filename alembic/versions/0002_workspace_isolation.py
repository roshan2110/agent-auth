"""workspace isolation

Revision ID: 0002_workspace_isolation
Revises: 0001_initial_schema
Create Date: 2026-03-14 00:00:01
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "0002_workspace_isolation"
down_revision: Union[str, None] = "0001_initial_schema"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "workspace",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("workspace_id", sa.String(), nullable=False),
        sa.Column("name", sa.String(), nullable=False),
        sa.Column("owner_email", sa.String(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_workspace_workspace_id", "workspace", ["workspace_id"], unique=False)
    op.create_index("ix_workspace_owner_email", "workspace", ["owner_email"], unique=False)
    op.create_index("ix_workspace_created_at", "workspace", ["created_at"], unique=False)

    op.create_table(
        "workspacemember",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("workspace_id", sa.String(), nullable=False),
        sa.Column("user_email", sa.String(), nullable=False),
        sa.Column("role", sa.String(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_workspacemember_workspace_id", "workspacemember", ["workspace_id"], unique=False)
    op.create_index("ix_workspacemember_user_email", "workspacemember", ["user_email"], unique=False)
    op.create_index("ix_workspacemember_created_at", "workspacemember", ["created_at"], unique=False)

    op.add_column("agent", sa.Column("workspace_id", sa.String(), nullable=True))
    op.create_index("ix_agent_workspace_id", "agent", ["workspace_id"], unique=False)

    op.add_column("permissiongrant", sa.Column("workspace_id", sa.String(), nullable=True))
    op.create_index("ix_permissiongrant_workspace_id", "permissiongrant", ["workspace_id"], unique=False)

    op.add_column("apicredential", sa.Column("workspace_id", sa.String(), nullable=True))
    op.create_index("ix_apicredential_workspace_id", "apicredential", ["workspace_id"], unique=False)

    op.add_column("activitylog", sa.Column("workspace_id", sa.String(), nullable=True))
    op.create_index("ix_activitylog_workspace_id", "activitylog", ["workspace_id"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_activitylog_workspace_id", table_name="activitylog")
    op.drop_column("activitylog", "workspace_id")

    op.drop_index("ix_apicredential_workspace_id", table_name="apicredential")
    op.drop_column("apicredential", "workspace_id")

    op.drop_index("ix_permissiongrant_workspace_id", table_name="permissiongrant")
    op.drop_column("permissiongrant", "workspace_id")

    op.drop_index("ix_agent_workspace_id", table_name="agent")
    op.drop_column("agent", "workspace_id")

    op.drop_index("ix_workspacemember_created_at", table_name="workspacemember")
    op.drop_index("ix_workspacemember_user_email", table_name="workspacemember")
    op.drop_index("ix_workspacemember_workspace_id", table_name="workspacemember")
    op.drop_table("workspacemember")

    op.drop_index("ix_workspace_created_at", table_name="workspace")
    op.drop_index("ix_workspace_owner_email", table_name="workspace")
    op.drop_index("ix_workspace_workspace_id", table_name="workspace")
    op.drop_table("workspace")
