import uuid
from datetime import datetime

from sqlalchemy import Boolean, CheckConstraint, DateTime, Integer, String, func, text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    # Always stored lowercase (enforced by a CHECK constraint below).
    email: Mapped[str] = mapped_column(String(320), unique=True, nullable=False)
    # Argon2 hash. The real password is never stored.
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    # IMPORTANT: the application database role is NOT allowed to write this column.
    # Code must never set it; the database default ('user') is used for every new account.
    # Only the owner role (first-admin command) can create an admin.
    role: Mapped[str] = mapped_column(String(16), nullable=False, server_default=text("'user'"))
    full_name: Mapped[str] = mapped_column(String(120), nullable=False, server_default=text("''"))
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"))
    failed_login_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        CheckConstraint("email = lower(email)", name="email_lowercase"),
        CheckConstraint("role IN ('user', 'admin')", name="role_valid"),
        CheckConstraint("failed_login_count >= 0", name="failed_login_count_not_negative"),
    )
