import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, String, func, text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class DocumentShare(Base):
    """Gives one user VIEW or DOWNLOAD access to one document.

    Revoking does NOT delete the row. It sets revoked_at/revoked_by, so history is kept.
    """

    __tablename__ = "document_shares"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    document_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("documents.id"), nullable=False, index=True
    )
    shared_with_user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id"), nullable=False, index=True
    )
    permission: Mapped[str] = mapped_column(String(16), nullable=False)  # 'VIEW' or 'DOWNLOAD'
    granted_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    granted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)

    __table_args__ = (
        CheckConstraint("permission IN ('VIEW', 'DOWNLOAD')", name="permission_valid"),
        CheckConstraint("(revoked_at IS NULL) = (revoked_by IS NULL)", name="revoked_fields_together"),
        CheckConstraint("expires_at IS NULL OR expires_at > granted_at", name="expiry_after_grant"),
        # A user may have only ONE not-revoked share per document.
        # (An expired-but-not-revoked share still counts: the share service must mark it revoked
        #  before creating a new one.)
        Index(
            "uq_document_shares_one_active",
            "document_id",
            "shared_with_user_id",
            unique=True,
            postgresql_where=text("revoked_at IS NULL"),
        ),
    )
