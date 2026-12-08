"""add user profile fields and document title/description metadata

Revision ID: 0002
Revises: 0001
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0002"
down_revision: Union[str, None] = "0001"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "users",
        sa.Column("full_name", sa.String(length=120), server_default=sa.text("''"), nullable=False),
    )
    op.add_column(
        "users",
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
    )
    op.add_column(
        "documents",
        sa.Column("title", sa.String(length=200), nullable=True),
    )
    op.add_column(
        "documents",
        sa.Column("description", sa.Text(), nullable=True),
    )

    # Extend column-level grants for trustvault_app without weakening role immutability.
    op.execute("GRANT INSERT (full_name) ON users TO trustvault_app")
    op.execute("GRANT UPDATE (full_name, updated_at) ON users TO trustvault_app")
    op.execute("GRANT UPDATE (title, description) ON documents TO trustvault_app")


def downgrade() -> None:
    op.execute("REVOKE UPDATE (title, description) ON documents FROM trustvault_app")
    op.execute("REVOKE UPDATE (full_name, updated_at) ON users FROM trustvault_app")
    op.execute("REVOKE INSERT (full_name) ON users FROM trustvault_app")

    op.drop_column("documents", "description")
    op.drop_column("documents", "title")
    op.drop_column("users", "updated_at")
    op.drop_column("users", "full_name")
