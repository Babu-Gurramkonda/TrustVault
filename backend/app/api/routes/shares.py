"""Document sharing and immediate revocation routes (owner/admin only)."""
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
)
from app.api.routes.documents import NO_STORE_HEADERS, authorize_document_access
from app.core.config import Settings
from app.core.database import get_db
from app.models.document_share import DocumentShare
from app.models.user import User
from app.schemas.documents import ShareCreateRequest, ShareRecord
from app.services.audit import record_audit_event, write_audit_checkpoint

router = APIRouter(prefix="/api/documents", tags=["shares"])


def _to_share_record(
    share: DocumentShare,
    *,
    target_user: User,
    doc_filename: str | None = None,
    doc_title: str | None = None,
    now: datetime,
) -> ShareRecord:
    is_active = (
        share.revoked_at is None
        and (share.expires_at is None or share.expires_at > now)
    )
    return ShareRecord(
        id=share.id,
        document_id=share.document_id,
        document_filename=doc_filename,
        document_title=doc_title,
        shared_with_user_id=share.shared_with_user_id,
        shared_with_email=target_user.email,
        shared_with_name=target_user.full_name,
        permission=share.permission,  # type: ignore[arg-type]
        granted_by=share.granted_by,
        granted_at=share.granted_at,
        expires_at=share.expires_at,
        revoked_at=share.revoked_at,
        revoked_by=share.revoked_by,
        is_active=is_active,
    )


@router.get("/{doc_id}/shares", response_model=list[ShareRecord])
def list_document_shares(
    doc_id: uuid.UUID,
    request: Request,
    response: Response,
    auth: AuthContext = Depends(require_auth),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> list[ShareRecord]:
    for k, v in NO_STORE_HEADERS.items():
        response.headers[k] = v
    doc, _, _ = authorize_document_access(
        db,
        settings,
        request,
        doc_id=doc_id,
        user=auth.user,
        require_owner=True,
        allow_admin_management=True,
    )
    now = datetime.now(timezone.utc)
    rows = db.execute(
        select(DocumentShare, User)
        .join(User, User.id == DocumentShare.shared_with_user_id)
        .where(DocumentShare.document_id == doc.id)
        .order_by(DocumentShare.granted_at.desc())
    ).all()

    return [
        _to_share_record(
            share,
            target_user=target_user,
            doc_filename=doc.original_filename,
            doc_title=doc.title,
            now=now,
        )
        for share, target_user in rows
    ]


@router.post("/{doc_id}/shares", response_model=ShareRecord, status_code=status.HTTP_201_CREATED)
def share_document(
    doc_id: uuid.UUID,
    payload: ShareCreateRequest,
    request: Request,
    auth: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> ShareRecord:
    doc, _, _ = authorize_document_access(
        db,
        settings,
        request,
        doc_id=doc_id,
        user=auth.user,
        require_owner=True,
        allow_admin_management=False,
    )

    now = datetime.now(timezone.utc)
    target_email = payload.email.strip().lower()
    target_user = db.execute(
        select(User).where(User.email == target_email, User.is_active.is_(True))
    ).scalar_one_or_none()
    if target_user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target registered user not found")

    if target_user.id == doc.owner_id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot share a document with its owner")

    expires_at = payload.expires_at
    if expires_at is not None:
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        if expires_at <= now:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Expiration must be in the future")

    # Revoke any previously unrevoked share (including expired ones) before inserting a new one,
    # preserving history while satisfying uq_document_shares_one_active.
    existing_active = db.execute(
        select(DocumentShare).where(
            DocumentShare.document_id == doc.id,
            DocumentShare.shared_with_user_id == target_user.id,
            DocumentShare.revoked_at.is_(None),
        )
    ).scalar_one_or_none()
    if existing_active is not None:
        existing_active.revoked_at = now
        existing_active.revoked_by = auth.user.id
        db.flush()

    share = DocumentShare(
        document_id=doc.id,
        shared_with_user_id=target_user.id,
        permission=payload.permission,
        granted_by=auth.user.id,
        granted_at=now,
        expires_at=expires_at,
    )
    db.add(share)
    db.flush()

    entry = record_audit_event(
        db,
        settings,
        action="DOCUMENT_SHARED",
        outcome="success",
        request_id=get_request_id(request),
        actor_user_id=auth.user.id,
        actor_role=auth.user.role,
        resource_type="document",
        resource_id=doc.id,
        ip_address=get_client_ip(request),
        details={
            "share_id": str(share.id),
            "shared_with_user_id": str(target_user.id),
            "shared_with_email": target_user.email,
            "permission": payload.permission,
            "expires_at": expires_at.isoformat() if expires_at else None,
        },
    )
    db.commit()
    db.refresh(share)
    write_audit_checkpoint(settings, entry)

    return _to_share_record(
        share,
        target_user=target_user,
        doc_filename=doc.original_filename,
        doc_title=doc.title,
        now=now,
    )


def _perform_revoke(
    doc_id: uuid.UUID,
    share_id: uuid.UUID,
    request: Request,
    auth: AuthContext,
    db: Session,
    settings: Settings,
) -> ShareRecord:
    doc, _, _ = authorize_document_access(
        db,
        settings,
        request,
        doc_id=doc_id,
        user=auth.user,
        require_owner=True,
        allow_admin_management=True,
    )
    row = db.execute(
        select(DocumentShare, User)
        .join(User, User.id == DocumentShare.shared_with_user_id)
        .where(DocumentShare.id == share_id, DocumentShare.document_id == doc.id)
    ).first()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Share record not found")

    share, target_user = row
    now = datetime.now(timezone.utc)
    if share.revoked_at is None:
        share.revoked_at = now
        share.revoked_by = auth.user.id
        entry = record_audit_event(
            db,
            settings,
            action="DOCUMENT_SHARE_REVOKED",
            outcome="success",
            request_id=get_request_id(request),
            actor_user_id=auth.user.id,
            actor_role=auth.user.role,
            resource_type="document",
            resource_id=doc.id,
            ip_address=get_client_ip(request),
            details={
                "share_id": str(share.id),
                "revoked_user_id": str(target_user.id),
                "revoked_user_email": target_user.email,
            },
        )
        db.commit()
        db.refresh(share)
        write_audit_checkpoint(settings, entry)

    return _to_share_record(
        share,
        target_user=target_user,
        doc_filename=doc.original_filename,
        doc_title=doc.title,
        now=now,
    )


@router.post("/{doc_id}/shares/{share_id}/revoke", response_model=ShareRecord)
def revoke_share_post(
    doc_id: uuid.UUID,
    share_id: uuid.UUID,
    request: Request,
    auth: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> ShareRecord:
    return _perform_revoke(doc_id, share_id, request, auth, db, settings)


@router.delete("/{doc_id}/shares/{share_id}", response_model=ShareRecord)
def revoke_share_delete(
    doc_id: uuid.UUID,
    share_id: uuid.UUID,
    request: Request,
    auth: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> ShareRecord:
    return _perform_revoke(doc_id, share_id, request, auth, db, settings)
