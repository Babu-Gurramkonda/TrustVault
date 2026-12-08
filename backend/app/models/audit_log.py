import uuid
from datetime import datetime

from sqlalchemy import BigInteger, CheckConstraint, DateTime, ForeignKey, String, Text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base

HEX64 = "^[0-9a-f]{64}$"


class AuditLog(Base):
    """Append-only, tamper-evident log. Each entry stores the hash of the entry before it.

    The application role can only INSERT and SELECT here, and a database trigger blocks
    UPDATE/DELETE/TRUNCATE for everyone (see the migration).
    """

    __tablename__ = "audit_logs"

    # NOT auto-numbered: the audit service assigns seq = last + 1 while holding the chain lock,
    # so numbers are gapless even after rollbacks (database sequences leave gaps).
    seq: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=False)
    # Written as an exact UTC time with microseconds; the hash covers its fixed text form.
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    # One ID per HTTP request. UNIQUE, so a single request can never create two audit entries
    # (this is how "exactly once" is enforced by the database). NULL for non-HTTP events.
    request_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), unique=True, nullable=True)

    # NULL for failed logins with an unknown email.
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id"), nullable=True, index=True
    )
    actor_role: Mapped[str | None] = mapped_column(String(16), nullable=True)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    resource_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), nullable=True, index=True
    )
    outcome: Mapped[str] = mapped_column(String(16), nullable=False)
    reason_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(45), nullable=True)
    # Keyed hash (HMAC) of an attempted login email that is not a registered user. Never the raw text.
    attempted_identifier_hmac: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # Canonical JSON TEXT (not JSONB): we hash these exact characters, and JSONB may re-order keys.
    details: Mapped[str | None] = mapped_column(Text, nullable=True)

    prev_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    entry_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)

    __table_args__ = (
        CheckConstraint("seq >= 1", name="seq_positive"),
        CheckConstraint(f"prev_hash ~ '{HEX64}'", name="prev_hash_is_hex"),
        CheckConstraint(f"entry_hash ~ '{HEX64}'", name="entry_hash_is_hex"),
        # Only entry #1 may (and must) have the all-zero "genesis" previous hash.
        CheckConstraint("(seq = 1) = (prev_hash = repeat('0', 64))", name="genesis_rule"),
        CheckConstraint("outcome IN ('success', 'denied', 'failure')", name="outcome_valid"),
        CheckConstraint(
            "actor_role IS NULL OR actor_role IN ('user', 'admin', 'system')", name="actor_role_valid"
        ),
        CheckConstraint(
            f"attempted_identifier_hmac IS NULL OR attempted_identifier_hmac ~ '{HEX64}'",
            name="identifier_hmac_is_hex",
        ),
    )
