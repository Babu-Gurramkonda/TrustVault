"""Profile and security settings routes: update profile, change password, list/revoke active sessions."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import (
    AuthContext,
    get_app_settings,
    get_client_ip,
    get_request_id,
    require_auth,
    require_csrf,
    set_auth_cookies,
)
from app.api.routes.auth import _issue_session, to_user_public
from app.core.config import Settings
from app.core.database import get_db
from app.models.session import UserSession
from app.schemas.auth import (
    AuthResponse,
    ChangePasswordRequest,
    ProfileUpdateRequest,
    SessionSummary,
    UserPublic,
)
from app.services.audit import record_audit_event, write_audit_checkpoint
from app.services.security import hash_password, verify_password

router = APIRouter(prefix="/api", tags=["profile-security"])


@router.get("/profile", response_model=UserPublic)
def get_profile(auth: AuthContext = Depends(require_auth)) -> UserPublic:
    return to_user_public(auth.user)


@router.patch("/profile", response_model=UserPublic)
def update_profile(
    payload: ProfileUpdateRequest,
    request: Request,
    auth: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> UserPublic:
    now = datetime.now(timezone.utc)
    auth.user.full_name = payload.full_name
    auth.user.updated_at = now
    entry = record_audit_event(
        db,
        settings,
        action="PROFILE_UPDATED",
        outcome="success",
        request_id=get_request_id(request),
        actor_user_id=auth.user.id,
        actor_role=auth.user.role,
        resource_type="user",
        resource_id=auth.user.id,
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(auth.user)
    write_audit_checkpoint(settings, entry)
    return to_user_public(auth.user)


@router.get("/security/sessions", response_model=list[SessionSummary])
def list_sessions(
    auth: AuthContext = Depends(require_auth),
    db: Session = Depends(get_db),
) -> list[SessionSummary]:
    rows = (
        db.execute(
            select(UserSession)
            .where(UserSession.user_id == auth.user.id)
            .order_by(UserSession.created_at.desc())
            .limit(25)
        )
        .scalars()
        .all()
    )
    return [
        SessionSummary(
            id=s.id,
            created_at=s.created_at,
            last_seen_at=s.last_seen_at,
            expires_at=s.expires_at,
            revoked_at=s.revoked_at,
            ip_address=s.ip_address,
            user_agent=s.user_agent,
            is_current=(s.id == auth.session.id),
        )
        for s in rows
    ]


@router.post("/security/sessions/{session_id}/revoke")
def revoke_session(
    session_id: uuid.UUID,
    request: Request,
    auth: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> dict[str, str]:
    target = db.execute(
        select(UserSession).where(UserSession.id == session_id)
    ).scalar_one_or_none()
    if target is None or target.user_id != auth.user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found")

    if target.revoked_at is None:
        target.revoked_at = datetime.now(timezone.utc)
        entry = record_audit_event(
            db,
            settings,
            action="SESSION_REVOKED",
            outcome="success",
            request_id=get_request_id(request),
            actor_user_id=auth.user.id,
            actor_role=auth.user.role,
            resource_type="session",
            resource_id=target.id,
            ip_address=get_client_ip(request),
        )
        db.commit()
        write_audit_checkpoint(settings, entry)
    return {"status": "revoked"}


@router.post("/security/change-password", response_model=AuthResponse)
def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    response: Response,
    auth: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> AuthResponse:
    now = datetime.now(timezone.utc)
    request_id = get_request_id(request)
    ip_addr = get_client_ip(request)

    if not verify_password(auth.user.password_hash, payload.current_password):
        entry = record_audit_event(
            db,
            settings,
            action="PASSWORD_CHANGE_FAILED",
            outcome="failure",
            request_id=request_id,
            actor_user_id=auth.user.id,
            actor_role=auth.user.role,
            resource_type="user",
            resource_id=auth.user.id,
            reason_code="BAD_CURRENT_PASSWORD",
            ip_address=ip_addr,
        )
        db.commit()
        write_audit_checkpoint(settings, entry)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Current password is incorrect")

    auth.user.password_hash = hash_password(payload.new_password)
    auth.user.updated_at = now

    # Revoke all existing sessions for this user and issue a fresh rotated session.
    active_sessions = (
        db.execute(
            select(UserSession).where(
                UserSession.user_id == auth.user.id,
                UserSession.revoked_at.is_(None),
            )
        )
        .scalars()
        .all()
    )
    for sess in active_sessions:
        sess.revoked_at = now

    new_sess, raw_session, raw_csrf = _issue_session(db, settings, request, user=auth.user, now=now)
    entry = record_audit_event(
        db,
        settings,
        action="PASSWORD_CHANGED",
        outcome="success",
        request_id=request_id,
        actor_user_id=auth.user.id,
        actor_role=auth.user.role,
        resource_type="user",
        resource_id=auth.user.id,
        ip_address=ip_addr,
        details={"new_session_id": str(new_sess.id)},
    )
    db.commit()
    db.refresh(auth.user)
    write_audit_checkpoint(settings, entry)

    set_auth_cookies(response, settings, raw_session_token=raw_session, raw_csrf_token=raw_csrf)
    return AuthResponse(
        user=to_user_public(auth.user),
        csrf_token=raw_csrf,
        idle_timeout_minutes=settings.session_idle_timeout_minutes,
    )
