import uuid
from datetime import datetime

from sqlalchemy import BigInteger, CheckConstraint, DateTime, ForeignKey, Integer, String, Text, func, text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.constants import ALLOWED_UPLOAD_CONTENT_TYPES
from app.models.base import Base

_ALLOWED_CONTENT_TYPES_SQL = ", ".join(f"'{ct}'" for ct in ALLOWED_UPLOAD_CONTENT_TYPES)


class Document(Base):
    __tablename__ = "documents"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    # Set by the SERVER from the logged-in session. Never taken from the client.
    owner_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id"), nullable=False, index=True
    )
    # Optional human-friendly title & description (display only).
    title: Mapped[str | None] = mapped_column(String(200), nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    # For display only. NEVER used to build a path on disk.
    original_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    # Random name of the file inside the private storage backend.
    storage_key: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    content_type: Mapped[str] = mapped_column(String(100), nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    preview_status: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default=text("'pending'")
    )
    page_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # Soft delete: the row stays so the audit history still makes sense.
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        CheckConstraint("size_bytes > 0", name="size_positive"),
        CheckConstraint("sha256 ~ '^[0-9a-f]{64}$'", name="sha256_is_hex"),
        CheckConstraint(
            f"content_type IN ({_ALLOWED_CONTENT_TYPES_SQL})",
            name="content_type_allowed",
        ),
        CheckConstraint(
            "preview_status IN ('pending', 'ready', 'failed')", name="preview_status_valid"
        ),
        CheckConstraint("page_count IS NULL OR page_count > 0", name="page_count_positive"),
        CheckConstraint(
            "preview_status <> 'ready' OR page_count IS NOT NULL", name="ready_needs_page_count"
        ),
    )
