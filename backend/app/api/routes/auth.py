"""Authentication routes: register, login (session rotation + lockout), logout, and current user."""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import (
    CSRF_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    AuthContext,
    clear_auth_cookies,
    get_app_settings,
    get_client_ip,
    get_email_sender,
    get_rate_limiter,
    get_request_id,
    get_user_agent,
    require_auth,
    require_auth_optional_touch,
    require_csrf,
    set_auth_cookies,
)
from app.core.config import Settings
from app.core.database import get_db
from app.core.rate_limit import SlidingWindowRateLimiter
from app.models.password_reset_token import PasswordResetToken
from app.models.session import UserSession
from app.models.user import User
from app.schemas.auth import (
    AuthResponse,
    ForgotPasswordRequest,
    LoginRequest,
    RegisterRequest,
    ResetPasswordRequest,
    SessionKeepAliveResponse,
    StatusMessageResponse,
    UserPublic,
)
from app.services.audit import record_audit_event, write_audit_checkpoint
from app.services.email import (
    EmailConfigurationError,
    EmailDeliveryError,
    EmailSender,
    UnconfiguredEmailSender,
)
from app.services.security import generate_token_pair, hash_password, sha256_hex, verify_password

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/auth", tags=["auth"])

MAX_FAILED_LOGINS = 5
LOCKOUT_MINUTES = 15
# Precomputed dummy Argon2id hash so unknown-email logins still spend comparable verification time.
_DUMMY_ARGON2_HASH = hash_password("TrustVault-Dummy-Timing-Guard-Password!")


def to_user_public(user: User) -> UserPublic:
    return UserPublic(
        id=user.id,
        email=user.email,
        full_name=user.full_name,
        role=user.role,
        is_active=user.is_active,
        created_at=user.created_at,
        updated_at=user.updated_at,
    )


def _revoke_existing_cookie_session(request: Request, db: Session, now: datetime) -> None:
    raw = request.cookies.get(SESSION_COOKIE_NAME)
    if not raw:
        return
    existing = db.execute(
        select(UserSession).where(
            UserSession.token_hash == sha256_hex(raw),
            UserSession.revoked_at.is_(None),
        )
    ).scalar_one_or_none()
    if existing is not None:
        existing.revoked_at = now


def _issue_session(
    db: Session,
    settings: Settings,
    request: Request,
    *,
    user: User,
    now: datetime,
) -> tuple[UserSession, str, str]:
    raw_session, session_hash = generate_token_pair()
    raw_csrf, csrf_hash = generate_token_pair()
    user_session = UserSession(
        user_id=user.id,
        token_hash=session_hash,
        csrf_token_hash=csrf_hash,
        created_at=now,
        last_seen_at=now,
        expires_at=now + timedelta(hours=settings.session_absolute_timeout_hours),
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
    )
    db.add(user_session)
    db.flush()
    return user_session, raw_session, raw_csrf


def _enforce_ip_rate_limit(
    rate_limiter: SlidingWindowRateLimiter,
    *,
    bucket: str,
    ip_addr: str | None,
    limit: int,
    window_seconds: int,
    detail: str,
) -> None:
    key = f"{bucket}:{ip_addr or 'unknown'}"
    if not rate_limiter.allow(key, limit=limit, window_seconds=window_seconds):
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=detail)


@router.post("/register", response_model=AuthResponse, status_code=status.HTTP_201_CREATED)
def register(
    payload: RegisterRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    rate_limiter: SlidingWindowRateLimiter = Depends(get_rate_limiter),
) -> AuthResponse:
    normalized_email = payload.email.strip().lower()
    now = datetime.now(timezone.utc)
    request_id = get_request_id(request)
    ip_addr = get_client_ip(request, settings)
    _enforce_ip_rate_limit(
        rate_limiter,
        bucket="register",
        ip_addr=ip_addr,
        limit=settings.register_rate_limit_per_ip,
        window_seconds=settings.auth_rate_limit_window_seconds,
        detail="Too many registration attempts. Please try again later.",
    )

    existing = db.execute(select(User.id).where(User.email == normalized_email)).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="An account with this email already exists")

    user = User(
        email=normalized_email,
        full_name=payload.full_name,
        password_hash=hash_password(payload.password),
    )
    db.add(user)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists",
        ) from exc

    _revoke_existing_cookie_session(request, db, now)
    _, raw_session, raw_csrf = _issue_session(db, settings, request, user=user, now=now)
    audit_entry = record_audit_event(
        db,
        settings,
        action="USER_REGISTERED",
        outcome="success",
        request_id=request_id,
        actor_user_id=user.id,
        actor_role=user.role,
        resource_type="user",
        resource_id=user.id,
        ip_address=ip_addr,
        details={"email": user.email},
    )
    db.commit()
    db.refresh(user)
    write_audit_checkpoint(settings, audit_entry)

    set_auth_cookies(response, settings, raw_session_token=raw_session, raw_csrf_token=raw_csrf)
    return AuthResponse(
        user=to_user_public(user),
        csrf_token=raw_csrf,
        idle_timeout_minutes=settings.session_idle_timeout_minutes,
    )


@router.post("/login", response_model=AuthResponse)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    rate_limiter: SlidingWindowRateLimiter = Depends(get_rate_limiter),
) -> AuthResponse:
    normalized_email = payload.email.strip().lower()
    now = datetime.now(timezone.utc)
    request_id = get_request_id(request)
    ip_addr = get_client_ip(request, settings)
    _enforce_ip_rate_limit(
        rate_limiter,
        bucket="login",
        ip_addr=ip_addr,
        limit=settings.login_rate_limit_per_ip,
        window_seconds=settings.auth_rate_limit_window_seconds,
        detail="Too many login attempts. Please try again later.",
    )

    user = db.execute(select(User).where(User.email == normalized_email)).scalar_one_or_none()
    if user is None:
        verify_password(_DUMMY_ARGON2_HASH, payload.password)
        entry = record_audit_event(
            db,
            settings,
            action="LOGIN_FAILED",
            outcome="failure",
            request_id=request_id,
            actor_user_id=None,
            actor_role=None,
            resource_type="session",
            reason_code="UNKNOWN_USER",
            ip_address=ip_addr,
            attempted_identifier=normalized_email,
        )
        db.commit()
        write_audit_checkpoint(settings, entry)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")

    if user.locked_until is not None and user.locked_until > now:
        entry = record_audit_event(
            db,
            settings,
            action="LOGIN_FAILED",
            outcome="denied",
            request_id=request_id,
            actor_user_id=user.id,
            actor_role=user.role,
            resource_type="session",
            reason_code="ACCOUNT_LOCKED",
            ip_address=ip_addr,
        )
        db.commit()
        write_audit_checkpoint(settings, entry)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password, or account temporarily locked",
        )

    if not verify_password(user.password_hash, payload.password):
        user.failed_login_count += 1
        if user.failed_login_count >= MAX_FAILED_LOGINS:
            user.locked_until = now + timedelta(minutes=LOCKOUT_MINUTES)
        entry = record_audit_event(
            db,
            settings,
            action="LOGIN_FAILED",
            outcome="failure",
            request_id=request_id,
            actor_user_id=user.id,
            actor_role=user.role,
            resource_type="session",
            reason_code="BAD_PASSWORD",
            ip_address=ip_addr,
            details={"failed_login_count": user.failed_login_count},
        )
        db.commit()
        write_audit_checkpoint(settings, entry)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")

    if not user.is_active:
        entry = record_audit_event(
            db,
            settings,
            action="LOGIN_FAILED",
            outcome="denied",
            request_id=request_id,
            actor_user_id=user.id,
            actor_role=user.role,
            resource_type="session",
            reason_code="ACCOUNT_DISABLED",
            ip_address=ip_addr,
        )
        db.commit()
        write_audit_checkpoint(settings, entry)
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is disabled")

    user.failed_login_count = 0
    user.locked_until = None
    # Rotate any pre-existing session cookie to prevent session fixation attacks.
    _revoke_existing_cookie_session(request, db, now)
    new_session, raw_session, raw_csrf = _issue_session(db, settings, request, user=user, now=now)

    entry = record_audit_event(
        db,
        settings,
        action="LOGIN_SUCCEEDED",
        outcome="success",
        request_id=request_id,
        actor_user_id=user.id,
        actor_role=user.role,
        resource_type="session",
        resource_id=new_session.id,
        ip_address=ip_addr,
    )
    db.commit()
    write_audit_checkpoint(settings, entry)

    set_auth_cookies(response, settings, raw_session_token=raw_session, raw_csrf_token=raw_csrf)
    return AuthResponse(
        user=to_user_public(user),
        csrf_token=raw_csrf,
        idle_timeout_minutes=settings.session_idle_timeout_minutes,
    )


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    reason: Literal["manual", "inactivity"] = Query(default="manual"),
    auth: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> dict[str, str]:
    now = datetime.now(timezone.utc)
    auth.session.revoked_at = now
    audit_details = {"reason": "inactivity"} if reason == "inactivity" else None
    entry = record_audit_event(
        db,
        settings,
        action="LOGOUT",
        outcome="success",
        request_id=get_request_id(request),
        actor_user_id=auth.user.id,
        actor_role=auth.user.role,
        resource_type="session",
        resource_id=auth.session.id,
        ip_address=get_client_ip(request),
        details=audit_details,
    )
    db.commit()
    write_audit_checkpoint(settings, entry)
    clear_auth_cookies(response, settings)
    return {"status": "logged_out"}


@router.get("/me", response_model=AuthResponse)
def get_me(
    request: Request,
    response: Response,
    auth: AuthContext = Depends(require_auth_optional_touch),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> AuthResponse:
    raw_csrf = request.cookies.get(CSRF_COOKIE_NAME)
    if not raw_csrf or sha256_hex(raw_csrf) != auth.session.csrf_token_hash:
        # Preserve read-only GET; read existing CSRF cookie when valid.
        raw_csrf = ""
    return AuthResponse(
        user=to_user_public(auth.user),
        csrf_token=raw_csrf,
        idle_timeout_minutes=settings.session_idle_timeout_minutes,
    )


@router.post("/keepalive", response_model=SessionKeepAliveResponse)
def keepalive_session(
    auth: AuthContext = Depends(require_csrf),
    settings: Settings = Depends(get_app_settings),
) -> SessionKeepAliveResponse:
    # require_csrf -> require_auth verifies active, unrevoked, unexpired session and bumps last_seen_at.
    return SessionKeepAliveResponse(
        status="active",
        idle_timeout_minutes=settings.session_idle_timeout_minutes,
        last_seen_at=auth.session.last_seen_at,
        expires_at=auth.session.expires_at,
    )


def _resolve_app_base_url(request: Request, settings: Settings) -> str:
    if settings.app_base_url:
        return settings.app_base_url.rstrip("/")
    return str(request.base_url).rstrip("/")


def _deliver_reset_email_task(
    email_sender: EmailSender,
    *,
    to_email: str,
    full_name: str,
    reset_url: str,
    expires_minutes: int,
) -> None:
    try:
        email_sender.send_password_reset_email(
            to_email=to_email,
            full_name=full_name,
            reset_url=reset_url,
            expires_minutes=expires_minutes,
        )
    except (EmailConfigurationError, EmailDeliveryError) as exc:
        logger.warning("Background password reset email failed: %s", exc.__class__.__name__)


@router.post("/forgot-password", response_model=StatusMessageResponse)
def forgot_password(
    payload: ForgotPasswordRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    email_sender: EmailSender = Depends(get_email_sender),
    rate_limiter: SlidingWindowRateLimiter = Depends(get_rate_limiter),
) -> StatusMessageResponse:
    if isinstance(email_sender, UnconfiguredEmailSender):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Password reset email is not configured. Configure SMTP settings in .env.",
        )

    normalized_email = payload.email.strip().lower()
    now = datetime.now(timezone.utc)
    request_id = get_request_id(request)
    ip_addr = get_client_ip(request, settings)
    _enforce_ip_rate_limit(
        rate_limiter,
        bucket="forgot_password",
        ip_addr=ip_addr,
        limit=settings.forgot_password_rate_limit_per_ip,
        window_seconds=settings.auth_rate_limit_window_seconds,
        detail="Too many password reset requests. Please try again later.",
    )
    generic_message = "If an account exists for that email, a password reset link has been sent."

    # Per-email cooldown returns the exact same 200 response silently to prevent email bombing and enumeration.
    if settings.forgot_password_cooldown_seconds > 0:
        if not rate_limiter.allow(
            f"forgot_email:{normalized_email}",
            limit=1,
            window_seconds=settings.forgot_password_cooldown_seconds,
        ):
            return StatusMessageResponse(message=generic_message)

    user = db.execute(select(User).where(User.email == normalized_email)).scalar_one_or_none()
    if user is None:
        entry = record_audit_event(
            db,
            settings,
            action="PASSWORD_RESET_REQUESTED",
            outcome="denied",
            request_id=request_id,
            actor_user_id=None,
            actor_role=None,
            resource_type="user",
            reason_code="UNKNOWN_USER",
            ip_address=ip_addr,
            attempted_identifier=normalized_email,
        )
        db.commit()
        write_audit_checkpoint(settings, entry)
        return StatusMessageResponse(message=generic_message)

    if not user.is_active:
        entry = record_audit_event(
            db,
            settings,
            action="PASSWORD_RESET_REQUESTED",
            outcome="denied",
            request_id=request_id,
            actor_user_id=user.id,
            actor_role=user.role,
            resource_type="user",
            resource_id=user.id,
            reason_code="ACCOUNT_DISABLED",
            ip_address=ip_addr,
        )
        db.commit()
        write_audit_checkpoint(settings, entry)
        return StatusMessageResponse(message=generic_message)

    existing_tokens = (
        db.execute(
            select(PasswordResetToken).where(
                PasswordResetToken.user_id == user.id,
                PasswordResetToken.used_at.is_(None),
                PasswordResetToken.revoked_at.is_(None),
            )
        )
        .scalars()
        .all()
    )
    for tok in existing_tokens:
        tok.revoked_at = now

    raw_token, token_hash = generate_token_pair()
    reset_token = PasswordResetToken(
        user_id=user.id,
        token_hash=token_hash,
        created_at=now,
        expires_at=now + timedelta(minutes=settings.password_reset_ttl_minutes),
        requested_ip=ip_addr,
    )
    db.add(reset_token)
    db.flush()

    reset_url = f"{_resolve_app_base_url(request, settings)}/reset-password?token={raw_token}"
    entry = record_audit_event(
        db,
        settings,
        action="PASSWORD_RESET_REQUESTED",
        outcome="success",
        request_id=request_id,
        actor_user_id=user.id,
        actor_role=user.role,
        resource_type="user",
        resource_id=user.id,
        ip_address=ip_addr,
    )
    db.commit()
    write_audit_checkpoint(settings, entry)
    # Dispatch SMTP asynchronously after committing so response timing cannot reveal account existence.
    background_tasks.add_task(
        _deliver_reset_email_task,
        email_sender,
        to_email=user.email,
        full_name=user.full_name,
        reset_url=reset_url,
        expires_minutes=settings.password_reset_ttl_minutes,
    )
    return StatusMessageResponse(message=generic_message)


@router.post("/reset-password", response_model=StatusMessageResponse)
def reset_password(
    payload: ResetPasswordRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    rate_limiter: SlidingWindowRateLimiter = Depends(get_rate_limiter),
) -> StatusMessageResponse:
    now = datetime.now(timezone.utc)
    request_id = get_request_id(request)
    ip_addr = get_client_ip(request, settings)
    _enforce_ip_rate_limit(
        rate_limiter,
        bucket="reset_password",
        ip_addr=ip_addr,
        limit=settings.reset_password_rate_limit_per_ip,
        window_seconds=settings.auth_rate_limit_window_seconds,
        detail="Too many password reset attempts. Please try again later.",
    )
    token_hash = sha256_hex(payload.token)

    row = db.execute(
        select(PasswordResetToken, User)
        .join(User, User.id == PasswordResetToken.user_id)
        .where(PasswordResetToken.token_hash == token_hash)
        .with_for_update(of=PasswordResetToken)
    ).first()

    if row is None:
        entry = record_audit_event(
            db,
            settings,
            action="PASSWORD_RESET_FAILED",
            outcome="denied",
            request_id=request_id,
            actor_user_id=None,
            actor_role=None,
            resource_type="user",
            reason_code="INVALID_OR_EXPIRED_TOKEN",
            ip_address=ip_addr,
        )
        db.commit()
        write_audit_checkpoint(settings, entry)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password reset link is invalid or has expired",
        )

    reset_token, user = row
    if reset_token.used_at is not None or reset_token.revoked_at is not None or reset_token.expires_at <= now:
        entry = record_audit_event(
            db,
            settings,
            action="PASSWORD_RESET_FAILED",
            outcome="denied",
            request_id=request_id,
            actor_user_id=user.id,
            actor_role=user.role,
            resource_type="user",
            resource_id=user.id,
            reason_code="INVALID_OR_EXPIRED_TOKEN",
            ip_address=ip_addr,
        )
        db.commit()
        write_audit_checkpoint(settings, entry)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password reset link is invalid or has expired",
        )

    if not user.is_active:
        entry = record_audit_event(
            db,
            settings,
            action="PASSWORD_RESET_FAILED",
            outcome="denied",
            request_id=request_id,
            actor_user_id=user.id,
            actor_role=user.role,
            resource_type="user",
            resource_id=user.id,
            reason_code="ACCOUNT_DISABLED",
            ip_address=ip_addr,
        )
        db.commit()
        write_audit_checkpoint(settings, entry)
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is disabled")

    reset_token.used_at = now
    other_tokens = (
        db.execute(
            select(PasswordResetToken).where(
                PasswordResetToken.user_id == user.id,
                PasswordResetToken.id != reset_token.id,
                PasswordResetToken.used_at.is_(None),
                PasswordResetToken.revoked_at.is_(None),
            )
        )
        .scalars()
        .all()
    )
    for tok in other_tokens:
        tok.revoked_at = now

    user.password_hash = hash_password(payload.new_password)
    user.updated_at = now
    user.failed_login_count = 0
    user.locked_until = None

    active_sessions = (
        db.execute(
            select(UserSession).where(
                UserSession.user_id == user.id,
                UserSession.revoked_at.is_(None),
            )
        )
        .scalars()
        .all()
    )
    for sess in active_sessions:
        sess.revoked_at = now

    entry = record_audit_event(
        db,
        settings,
        action="PASSWORD_RESET_COMPLETED",
        outcome="success",
        request_id=request_id,
        actor_user_id=user.id,
        actor_role=user.role,
        resource_type="user",
        resource_id=user.id,
        ip_address=ip_addr,
        details={"revoked_sessions": len(active_sessions)},
    )
    db.commit()
    write_audit_checkpoint(settings, entry)
    clear_auth_cookies(response, settings)
    return StatusMessageResponse(
        message="Password has been reset. You can now sign in with your new password."
    )
