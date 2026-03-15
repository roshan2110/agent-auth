"""add api key expiry column

Revision ID: 0004_api_key_expiry
Revises: 0003_rename_owner_role_to_super_admin
Create Date: 2026-03-14 00:00:03
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "0004_api_key_expiry"
down_revision: Union[str, None] = "0003_rename_owner_role_to_super_admin"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("apicredential", sa.Column("expires_at", sa.DateTime(), nullable=True))
    op.create_index("ix_apicredential_expires_at", "apicredential", ["expires_at"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_apicredential_expires_at", table_name="apicredential")
    op.drop_column("apicredential", "expires_at")

