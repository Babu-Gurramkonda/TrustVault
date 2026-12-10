"""Shared FastAPI dependencies for authentication, CSRF verification, storage, and request context."""
from __future__ import annotations

import ipaddress
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from fastapi import Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.constants import ROLE_ADMIN
from app.core.database import get_db
from app.core.rate_limit import SlidingWindowRateLimiter
from app.models.session import UserSession
from app.models.user import User
from app.services.email import EmailSender, build_email_sender
from app.services.security import sha256_hex, verify_csrf_token
from app.services.storage import StorageBackend, get_storage_backend

SESSION_COOKIE_NAME = "tv_session"
CSRF_COOKIE_NAME = "tv_csrf"

_rate_limiter = SlidingWindowRateLimiter()


@dataclass(frozen=True)
class AuthContext:
    user: User
    session: UserSession


def get_app_settings() -> Settings:
    return get_settings()


def get_storage(settings: Settings = Depends(get_app_settings)) -> StorageBackend:
    return get_storage_backend(settings)


def get_email_sender(settings: Settings = Depends(get_app_settings)) -> EmailSender:
    return build_email_sender(settings)


def get_rate_limiter() -> SlidingWindowRateLimiter:
    return _rate_limiter


def get_request_id(request: Request) -> uuid.UUID:
    rid = getattr(request.state, "request_id", None)
    if isinstance(rid, uuid.UUID):
        return rid
    generated = uuid.uuid4()
    request.state.request_id = generated
    return generated


def _is_trusted_proxy(ip_str: str, trusted_proxies: list[str]) -> bool:
    if not trusted_proxies:
        return False
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    for entry in trusted_proxies:
        try:
            net = ipaddress.ip_network(entry.strip(), strict=False)
            if addr in net:
                return True
        except ValueError:
            continue
    return False


def get_client_ip(request: Request, settings: Settings | None = None) -> str | None:
    peer_ip = request.client.host if request.client and request.client.host else None
    cfg = settings or get_settings()
    if peer_ip and _is_trusted_proxy(peer_ip, cfg.trusted_proxy_ips):
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            # Walk right-to-left and pick the rightmost hop not belonging to a trusted proxy.
            hops = [part.strip() for part in forwarded.split(",") if part.strip()]
            for hop in reversed(hops):
                try:
                    ipaddress.ip_address(hop)
                except ValueError:
                    continue
                if not _is_trusted_proxy(hop, cfg.trusted_proxy_ips):
                    return hop[:45]
    return peer_ip[:45] if peer_ip else None


def get_user_agent(request: Request) -> str | None:
    ua = request.headers.get("user-agent")
    return ua[:512] if ua else None


def set_auth_cookies(
    response: Response,
    settings: Settings,
    *,
    raw_session_token: str,
    raw_csrf_token: str,
) -> None:
    max_age = settings.session_absolute_timeout_hours * 3600
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_session_token,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
        path="/",
        max_age=max_age,
    )
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=raw_csrf_token,
        httponly=False,
        secure=settings.cookie_secure,
        samesite="lax",
        path="/",
        max_age=max_age,
    )


def clear_auth_cookies(response: Response, settings: Settings) -> None:
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
    )
    response.delete_cookie(
        key=CSRF_COOKIE_NAME,
        path="/",
        httponly=False,
        secure=settings.cookie_secure,
        samesite="lax",
    )


def _authenticate_session(
    request: Request,
    db: Session,
    settings: Settings,
    *,
    touch_last_seen: bool,
) -> AuthContext:
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    if not raw_token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")

    token_hash = sha256_hex(raw_token)
    now = datetime.now(timezone.utc)
    row = db.execute(
        select(UserSession, User)
        .join(User, User.id == UserSession.user_id)
        .where(UserSession.token_hash == token_hash)
    ).first()

    if row is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired session")

    user_session, user = row
    idle_cutoff = user_session.last_seen_at + timedelta(minutes=settings.session_idle_timeout_minutes)

    if user_session.revoked_at is not None or user_session.expires_at <= now or idle_cutoff <= now:
        if user_session.revoked_at is None:
            user_session.revoked_at = now
            db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired or revoked")

    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is disabled")

    if touch_last_seen:
        user_session.last_seen_at = now
        db.commit()
    return AuthContext(user=user, session=user_session)


def require_auth(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> AuthContext:
    return _authenticate_session(request, db, settings, touch_last_seen=True)


def require_auth_optional_touch(
    request: Request,
    touch: bool = True,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> AuthContext:
    return _authenticate_session(request, db, settings, touch_last_seen=touch)


def require_csrf(
    request: Request,
    auth: AuthContext = Depends(require_auth),
) -> AuthContext:
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        header_token = request.headers.get("x-csrf-token")
        if not verify_csrf_token(header_token, auth.session.csrf_token_hash):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid or missing CSRF token")
    return auth


def require_admin(auth: AuthContext = Depends(require_auth)) -> AuthContext:
    if auth.user.role != ROLE_ADMIN:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Administrator access required")
    return auth
