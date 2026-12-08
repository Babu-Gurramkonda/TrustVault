"""Create or promote the first TrustVault admin user using the trustvault_owner role.

Usage:
  python -m scripts.create_admin --email admin@example.com --name "Vault Admin"
"""
from __future__ import annotations

import argparse
import getpass
import sys

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.constants import FIRST_ADMIN_LOCK_KEY, ROLE_ADMIN
from app.models.audit_log import AuditLog
from app.models.user import User
from app.services.audit import record_audit_event, write_audit_checkpoint
from app.services.security import hash_password


class _OwnerSettings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env.migration", env_file_encoding="utf-8", extra="ignore")
    migration_database_url: SecretStr


def create_or_promote_admin(
    db: Session,
    settings: Settings,
    *,
    email: str,
    name: str,
    password: str,
) -> tuple[User, bool, AuditLog]:
    """Create a new admin user or promote an existing user, writing an audit entry atomically."""
    normalized_email = email.strip().lower()
    db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": FIRST_ADMIN_LOCK_KEY})
    existing = db.execute(select(User).where(User.email == normalized_email)).scalar_one_or_none()
    if existing is None:
        user = User(
            email=normalized_email,
            full_name=name.strip() or "TrustVault Admin",
            password_hash=hash_password(password),
            role=ROLE_ADMIN,
        )
        db.add(user)
        db.flush()
        created = True
        action = "ADMIN_CREATED"
    else:
        existing.role = ROLE_ADMIN
        existing.password_hash = hash_password(password)
        existing.failed_login_count = 0
        existing.locked_until = None
        user = existing
        db.flush()
        created = False
        action = "USER_PROMOTED"

    entry = record_audit_event(
        db,
        settings,
        action=action,
        outcome="success",
        actor_user_id=None,
        actor_role="system",
        resource_type="user",
        resource_id=user.id,
        details={"email": user.email, "role": ROLE_ADMIN},
    )
    return user, created, entry


def main() -> int:
    parser = argparse.ArgumentParser(description="Create a TrustVault admin user (requires MIGRATION_DATABASE_URL).")
    parser.add_argument("--email", required=True)
    parser.add_argument("--name", default="TrustVault Admin")
    args = parser.parse_args()

    email = args.email.strip().lower()
    password = getpass.getpass("Admin password (min 8 chars): ")
    if len(password) < 8:
        print("Password must be at least 8 characters.", file=sys.stderr)
        return 1

    settings = get_settings()
    engine = create_engine(_OwnerSettings().migration_database_url.get_secret_value(), future=True)
    try:
        with Session(engine) as db:
            user, created, entry = create_or_promote_admin(
                db, settings, email=email, name=args.name, password=password
            )
            db.commit()
            write_audit_checkpoint(settings, entry)
            verb = "Created admin user" if created else "Promoted existing user to admin"
            print(f"{verb}: {user.email}")
    finally:
        engine.dispose()
    return 0


if __name__ == "__main__":
    sys.exit(main())
