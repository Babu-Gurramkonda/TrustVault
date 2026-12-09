"""expand allowed document content types for office, text, and webp formats

Revision ID: 0004
Revises: 0003
"""
from typing import Sequence, Union

from alembic import op

from app.core.constants import ALLOWED_UPLOAD_CONTENT_TYPES

revision: str = "0004"
down_revision: Union[str, None] = "0003"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_OLD_CONTENT_TYPES_SQL = "'application/pdf', 'image/png', 'image/jpeg'"
_NEW_CONTENT_TYPES_SQL = ", ".join(f"'{ct}'" for ct in ALLOWED_UPLOAD_CONTENT_TYPES)


def upgrade() -> None:
    op.drop_constraint(op.f("ck_documents_content_type_allowed"), "documents", type_="check")
    op.create_check_constraint(
        op.f("ck_documents_content_type_allowed"),
        "documents",
        f"content_type IN ({_NEW_CONTENT_TYPES_SQL})",
    )


def downgrade() -> None:
    op.drop_constraint(op.f("ck_documents_content_type_allowed"), "documents", type_="check")
    op.create_check_constraint(
        op.f("ck_documents_content_type_allowed"),
        "documents",
        f"content_type IN ({_OLD_CONTENT_TYPES_SQL})",
    )
