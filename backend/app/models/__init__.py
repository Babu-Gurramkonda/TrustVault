"""Importing this package registers every table with SQLAlchemy (Alembic needs that)."""
from app.models.audit_log import AuditLog
from app.models.base import Base
from app.models.document import Document
from app.models.document_preview import DocumentPreview
from app.models.document_share import DocumentShare
from app.models.password_reset_token import PasswordResetToken
from app.models.session import UserSession
from app.models.user import User

__all__ = [
    "AuditLog",
    "Base",
    "Document",
    "DocumentPreview",
    "DocumentShare",
    "PasswordResetToken",
    "User",
    "UserSession",
]
