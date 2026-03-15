"""rename owner role to super_admin

Revision ID: 0003_rename_owner_role_to_super_admin
Revises: 0002_workspace_isolation
Create Date: 2026-03-14 00:00:02
"""

from typing import Sequence, Union

from alembic import op


# revision identifiers, used by Alembic.
revision: str = "0003_rename_owner_role_to_super_admin"
down_revision: Union[str, None] = "0002_workspace_isolation"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute("UPDATE workspacemember SET role='super_admin' WHERE role='owner'")


def downgrade() -> None:
    op.execute("UPDATE workspacemember SET role='owner' WHERE role='super_admin'")
