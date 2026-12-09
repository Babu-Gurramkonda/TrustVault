"""Append-only audit log viewing (scoped to owner's documents or admin) and chain verification."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, get_app_settings, require_admin, require_auth
from app.api.routes.documents import NO_STORE_HEADERS
from app.core.config import Settings
from app.core.constants import ROLE_ADMIN
from app.core.database import get_db
from app.models.audit_log import AuditLog
from app.models.document import Document
from app.models.user import User
from app.schemas.documents import AuditLogEntryOut, AuditVerificationOut
from app.services.audit import verify_audit_chain

router = APIRouter(prefix="/api/audit", tags=["audit"])


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _normalize_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


@router.get("", response_model=list[AuditLogEntryOut])
def list_audit_logs(
    response: Response,
    action: str | None = Query(default=None, max_length=64),
    outcome: str | None = Query(default=None, max_length=16),
    document_id: uuid.UUID | None = Query(default=None),
    filename: str | None = Query(default=None, max_length=255),
    user: str | None = Query(default=None, max_length=255),
    start_date: datetime | None = Query(default=None),
    end_date: datetime | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    auth: AuthContext = Depends(require_auth),
    db: Session = Depends(get_db),
) -> list[AuditLogEntryOut]:
    for k, v in NO_STORE_HEADERS.items():
        response.headers[k] = v

    norm_start = _normalize_utc(start_date) if start_date is not None else None
    norm_end = _normalize_utc(end_date) if end_date is not None else None
    if norm_start is not None and norm_end is not None and norm_start > norm_end:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="start_date must be earlier than or equal to end_date",
        )

    stmt = select(AuditLog)

    if auth.user.role != ROLE_ADMIN:
        owned_doc_ids = select(Document.id).where(Document.owner_id == auth.user.id)
        stmt = stmt.where(
            or_(
                and_(
                    AuditLog.resource_type == "document",
                    AuditLog.resource_id.in_(owned_doc_ids),
                ),
                and_(
                    AuditLog.actor_user_id == auth.user.id,
                    or_(AuditLog.resource_type.is_(None), AuditLog.resource_type != "document"),
                ),
            )
        )

    if action and action.strip():
        stmt = stmt.where(AuditLog.action == action.strip())
    if outcome and outcome.strip():
        stmt = stmt.where(AuditLog.outcome == outcome.strip())
    if document_id is not None:
        stmt = stmt.where(AuditLog.resource_type == "document", AuditLog.resource_id == document_id)

    if filename and filename.strip():
        pattern = f"%{_escape_like(filename.strip())}%"
        matching_doc_ids = select(Document.id).where(
            or_(
                Document.original_filename.ilike(pattern, escape="\\"),
                Document.title.ilike(pattern, escape="\\"),
            )
        )
        stmt = stmt.where(
            AuditLog.resource_type == "document",
            AuditLog.resource_id.in_(matching_doc_ids),
        )

    if user and user.strip():
        cleaned_user = user.strip()
        user_pattern = f"%{_escape_like(cleaned_user)}%"
        user_conditions = [
            User.email.ilike(user_pattern, escape="\\"),
            User.full_name.ilike(user_pattern, escape="\\"),
        ]
        try:
            parsed_uid = uuid.UUID(cleaned_user)
            user_conditions.append(User.id == parsed_uid)
        except ValueError:
            parsed_uid = None
        matching_user_ids = select(User.id).where(or_(*user_conditions))
        if parsed_uid is not None:
            stmt = stmt.where(
                or_(
                    AuditLog.actor_user_id == parsed_uid,
                    AuditLog.actor_user_id.in_(matching_user_ids),
                )
            )
        else:
            stmt = stmt.where(AuditLog.actor_user_id.in_(matching_user_ids))

    if norm_start is not None:
        stmt = stmt.where(AuditLog.occurred_at >= norm_start)
    if norm_end is not None:
        stmt = stmt.where(AuditLog.occurred_at <= norm_end)

    total_count = int(db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one())
    response.headers["X-Total-Count"] = str(total_count)
    response.headers["Access-Control-Expose-Headers"] = "X-Total-Count"

    rows = (
        db.execute(stmt.order_by(AuditLog.seq.desc()).offset(offset).limit(limit))
        .scalars()
        .all()
    )
    if not rows:
        return []

    actor_ids = {r.actor_user_id for r in rows if r.actor_user_id is not None}
    user_map: dict[uuid.UUID, tuple[str, str]] = {}
    if actor_ids:
        user_rows = db.execute(select(User.id, User.email, User.full_name).where(User.id.in_(actor_ids))).all()
        user_map = {uid: (email, full_name) for uid, email, full_name in user_rows}

    doc_ids = {r.resource_id for r in rows if r.resource_type == "document" and r.resource_id is not None}
    doc_map: dict[uuid.UUID, str] = {}
    if doc_ids:
        doc_rows = db.execute(
            select(Document.id, Document.original_filename).where(Document.id.in_(doc_ids))
        ).all()
        doc_map = {did: fname for did, fname in doc_rows}

    return [
        AuditLogEntryOut(
            seq=r.seq,
            occurred_at=r.occurred_at,
            request_id=r.request_id,
            actor_user_id=r.actor_user_id,
            actor_email=user_map[r.actor_user_id][0] if r.actor_user_id in user_map else None,
            actor_name=user_map[r.actor_user_id][1] if r.actor_user_id in user_map else None,
            actor_role=r.actor_role,
            action=r.action,
            resource_type=r.resource_type,
            resource_id=r.resource_id,
            resource_label=doc_map.get(r.resource_id) if r.resource_id else None,
            outcome=r.outcome,
            reason_code=r.reason_code,
            ip_address=r.ip_address,
            details=r.details,
            prev_hash=r.prev_hash,
            entry_hash=r.entry_hash,
        )
        for r in rows
    ]


@router.get("/verify", response_model=AuditVerificationOut)
def verify_audit_integrity(
    response: Response,
    auth: AuthContext = Depends(require_admin),  # noqa: ARG001
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> AuditVerificationOut:
    for k, v in NO_STORE_HEADERS.items():
        response.headers[k] = v
    res = verify_audit_chain(db, settings.audit_hmac_key.get_secret_value())
    return AuditVerificationOut(
        valid=res.valid,
        total_entries=res.total_entries,
        last_seq=res.last_seq,
        last_entry_hash=res.last_entry_hash,
        broken_at_seq=res.broken_at_seq,
        reason=res.reason,
    )
