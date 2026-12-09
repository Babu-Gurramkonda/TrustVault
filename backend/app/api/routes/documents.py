"""Document upload, listing, metadata, inline watermarked previewing, downloading, and soft-delete."""
from __future__ import annotations

import secrets
import uuid
from datetime import datetime, timezone

from collections.abc import Iterator

from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    HTTPException,
    Request,
    Response,
    UploadFile,
    status,
)
from fastapi.responses import StreamingResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import (
    AuthContext,
    get_app_settings,
    get_client_ip,
    get_request_id,
    get_storage,
    require_auth,
    require_csrf,
)
from app.core.config import Settings
from app.core.constants import PERMISSION_DOWNLOAD, ROLE_ADMIN
from app.core.database import get_db
from app.models.document import Document
from app.models.document_preview import DocumentPreview
from app.models.document_share import DocumentShare
from app.models.user import User
from app.schemas.documents import (
    DocumentSummary,
    DocumentUpdateRequest,
    DocumentViewManifest,
)
from app.services.audit import record_audit_event, write_audit_checkpoint
from app.services.documents import (
    DocumentValidationError,
    apply_viewer_watermark,
    compute_sha256_hex,
    detect_content_type,
    render_document_previews_isolated,
    sanitize_filename,
)
from app.services.storage import StorageBackend, StorageError

router = APIRouter(prefix="/api/documents", tags=["documents"])

NO_STORE_HEADERS = {
    "Cache-Control": "no-store, no-cache, must-revalidate, private",
    "Pragma": "no-cache",
    "Expires": "0",
    "X-Content-Type-Options": "nosniff",
}


def authorize_document_access(
    db: Session,
    settings: Settings,
    request: Request,
    *,
    doc_id: uuid.UUID,
    user: User,
    require_owner: bool = False,
    allow_admin_management: bool = False,
    require_download: bool = False,
    lock_share: bool = False,
) -> tuple[Document, DocumentShare | None, str]:
    """Server-side authorization check executed on EVERY sensitive document operation."""
    now = datetime.now(timezone.utc)
    doc = db.execute(
        select(Document).where(Document.id == doc_id, Document.deleted_at.is_(None))
    ).scalar_one_or_none()
    if doc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found")

    is_owner = doc.owner_id == user.id
    is_admin_mgmt = allow_admin_management and user.role == ROLE_ADMIN

    if require_owner:
        if not (is_owner or is_admin_mgmt):
            entry = record_audit_event(
                db,
                settings,
                action="DOCUMENT_ACCESS_DENIED",
                outcome="denied",
                request_id=get_request_id(request),
                actor_user_id=user.id,
                actor_role=user.role,
                resource_type="document",
                resource_id=doc.id,
                reason_code="NOT_OWNER",
                ip_address=get_client_ip(request),
            )
            db.commit()
            write_audit_checkpoint(settings, entry)
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only the document owner can perform this action",
            )
        return doc, None, "OWNER"

    if is_owner:
        return doc, None, "OWNER"

    share_stmt = select(DocumentShare).where(
        DocumentShare.document_id == doc.id,
        DocumentShare.shared_with_user_id == user.id,
        DocumentShare.revoked_at.is_(None),
        (DocumentShare.expires_at.is_(None)) | (DocumentShare.expires_at > now),
    )
    if lock_share:
        share_stmt = share_stmt.with_for_update(read=True, of=DocumentShare)
    share = db.execute(share_stmt).scalar_one_or_none()

    if share is None:
        entry = record_audit_event(
            db,
            settings,
            action="DOCUMENT_ACCESS_DENIED",
            outcome="denied",
            request_id=get_request_id(request),
            actor_user_id=user.id,
            actor_role=user.role,
            resource_type="document",
            resource_id=doc.id,
            reason_code="NO_ACTIVE_SHARE",
            ip_address=get_client_ip(request),
        )
        db.commit()
        write_audit_checkpoint(settings, entry)
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied")

    if require_download and share.permission != PERMISSION_DOWNLOAD:
        entry = record_audit_event(
            db,
            settings,
            action="DOCUMENT_DOWNLOAD_DENIED",
            outcome="denied",
            request_id=get_request_id(request),
            actor_user_id=user.id,
            actor_role=user.role,
            resource_type="document",
            resource_id=doc.id,
            reason_code="VIEW_ONLY_PERMISSION",
            ip_address=get_client_ip(request),
        )
        db.commit()
        write_audit_checkpoint(settings, entry)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Download is not permitted for view-only access",
        )

    return doc, share, share.permission


def _to_summary(
    doc: Document,
    *,
    is_owner: bool,
    permission: str,
    owner_email: str | None = None,
    active_share_count: int | None = None,
    share: DocumentShare | None = None,
) -> DocumentSummary:
    return DocumentSummary(
        id=doc.id,
        owner_id=doc.owner_id,
        owner_email=owner_email,
        title=doc.title,
        description=doc.description,
        original_filename=doc.original_filename,
        content_type=doc.content_type,
        size_bytes=doc.size_bytes,
        sha256=doc.sha256,
        preview_status=doc.preview_status,
        page_count=doc.page_count,
        created_at=doc.created_at,
        is_owner=is_owner,
        permission=permission,  # type: ignore[arg-type]
        active_share_count=active_share_count,
        share_id=share.id if share else None,
        share_expires_at=share.expires_at if share else None,
    )


async def _read_upload_bounded(upload: UploadFile, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await upload.read(64 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=f"File exceeds maximum allowed size of {max_bytes} bytes",
            )
        chunks.append(chunk)
    data = b"".join(chunks)
    if not data:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Uploaded file cannot be empty")
    return data


@router.post("", response_model=DocumentSummary, status_code=status.HTTP_201_CREATED)
async def upload_document(
    request: Request,
    file: UploadFile = File(...),
    title: str | None = Form(default=None),
    description: str | None = Form(default=None),
    auth: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    storage: StorageBackend = Depends(get_storage),
) -> DocumentSummary:
    raw_bytes = await _read_upload_bounded(file, settings.max_upload_bytes)
    safe_name = sanitize_filename(file.filename)
    clean_title = title.strip()[:200] if title and title.strip() else None
    clean_desc = description.strip()[:2000] if description and description.strip() else None

    try:
        content_type = detect_content_type(raw_bytes, safe_name)
        pages = await render_document_previews_isolated(
            raw_bytes,
            content_type,
            max_pages=settings.preview_max_pages,
            max_pixels=settings.preview_max_pixels,
            timeout_seconds=settings.render_timeout_seconds,
            cpu_seconds=settings.render_cpu_seconds,
            memory_limit_mb=settings.render_memory_limit_mb,
        )
    except DocumentValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    original_key = secrets.token_hex(32)
    preview_keys: list[str] = []

    try:
        storage.put_original(original_key, raw_bytes, content_type)
        for page in pages:
            p_key = f"{secrets.token_hex(24)}_p{page.page_number}.png"
            storage.put_preview(p_key, page.png_bytes, "image/png")
            preview_keys.append(p_key)
    except StorageError as exc:
        for pk in preview_keys:
            storage.delete_preview(pk)
        storage.delete_original(original_key)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Storage write failed") from exc

    try:
        doc = Document(
            owner_id=auth.user.id,
            title=clean_title,
            description=clean_desc,
            original_filename=safe_name,
            storage_key=original_key,
            content_type=content_type,
            size_bytes=len(raw_bytes),
            sha256=compute_sha256_hex(raw_bytes),
            preview_status="ready",
            page_count=len(pages),
        )
        db.add(doc)
        db.flush()

        for page, p_key in zip(pages, preview_keys, strict=True):
            db.add(
                DocumentPreview(
                    document_id=doc.id,
                    page_number=page.page_number,
                    storage_key=p_key,
                    width=page.width,
                    height=page.height,
                )
            )

        audit_entry = record_audit_event(
            db,
            settings,
            action="DOCUMENT_UPLOADED",
            outcome="success",
            request_id=get_request_id(request),
            actor_user_id=auth.user.id,
            actor_role=auth.user.role,
            resource_type="document",
            resource_id=doc.id,
            ip_address=get_client_ip(request),
            details={
                "original_filename": safe_name,
                "content_type": content_type,
                "size_bytes": len(raw_bytes),
                "page_count": len(pages),
            },
        )
        db.commit()
        db.refresh(doc)
        write_audit_checkpoint(settings, audit_entry)
    except Exception:
        db.rollback()
        for pk in preview_keys:
            storage.delete_preview(pk)
        storage.delete_original(original_key)
        raise

    return _to_summary(
        doc,
        is_owner=True,
        permission="OWNER",
        owner_email=auth.user.email,
        active_share_count=0,
    )


@router.get("/owned", response_model=list[DocumentSummary])
def list_owned_documents(
    response: Response,
    auth: AuthContext = Depends(require_auth),
    db: Session = Depends(get_db),
) -> list[DocumentSummary]:
    for k, v in NO_STORE_HEADERS.items():
        response.headers[k] = v
    now = datetime.now(timezone.utc)
    docs = (
        db.execute(
            select(Document)
            .where(Document.owner_id == auth.user.id, Document.deleted_at.is_(None))
            .order_by(Document.created_at.desc())
        )
        .scalars()
        .all()
    )
    if not docs:
        return []

    doc_ids = [d.id for d in docs]
    counts_rows = db.execute(
        select(DocumentShare.document_id, func.count(DocumentShare.id))
        .where(
            DocumentShare.document_id.in_(doc_ids),
            DocumentShare.revoked_at.is_(None),
            (DocumentShare.expires_at.is_(None)) | (DocumentShare.expires_at > now),
        )
        .group_by(DocumentShare.document_id)
    ).all()
    counts = {doc_id: int(cnt) for doc_id, cnt in counts_rows}

    return [
        _to_summary(
            d,
            is_owner=True,
            permission="OWNER",
            owner_email=auth.user.email,
            active_share_count=counts.get(d.id, 0),
        )
        for d in docs
    ]


@router.get("/shared-with-me", response_model=list[DocumentSummary])
def list_shared_with_me(
    response: Response,
    auth: AuthContext = Depends(require_auth),
    db: Session = Depends(get_db),
) -> list[DocumentSummary]:
    for k, v in NO_STORE_HEADERS.items():
        response.headers[k] = v
    now = datetime.now(timezone.utc)
    rows = db.execute(
        select(Document, DocumentShare, User.email)
        .join(DocumentShare, DocumentShare.document_id == Document.id)
        .join(User, User.id == Document.owner_id)
        .where(
            DocumentShare.shared_with_user_id == auth.user.id,
            DocumentShare.revoked_at.is_(None),
            (DocumentShare.expires_at.is_(None)) | (DocumentShare.expires_at > now),
            Document.deleted_at.is_(None),
        )
        .order_by(DocumentShare.granted_at.desc())
    ).all()

    return [
        _to_summary(
            doc,
            is_owner=False,
            permission=share.permission,
            owner_email=owner_email,
            share=share,
        )
        for doc, share, owner_email in rows
    ]


@router.get("/shared-by-me", response_model=list[DocumentSummary])
def list_shared_by_me(
    response: Response,
    auth: AuthContext = Depends(require_auth),
    db: Session = Depends(get_db),
) -> list[DocumentSummary]:
    for k, v in NO_STORE_HEADERS.items():
        response.headers[k] = v
    now = datetime.now(timezone.utc)
    rows = db.execute(
        select(Document, func.count(DocumentShare.id))
        .join(DocumentShare, DocumentShare.document_id == Document.id)
        .where(
            Document.owner_id == auth.user.id,
            Document.deleted_at.is_(None),
            DocumentShare.revoked_at.is_(None),
            (DocumentShare.expires_at.is_(None)) | (DocumentShare.expires_at > now),
        )
        .group_by(Document.id)
        .order_by(Document.created_at.desc())
    ).all()

    return [
        _to_summary(
            doc,
            is_owner=True,
            permission="OWNER",
            owner_email=auth.user.email,
            active_share_count=int(cnt),
        )
        for doc, cnt in rows
    ]


@router.get("/{doc_id}", response_model=DocumentSummary)
def get_document_details(
    doc_id: uuid.UUID,
    request: Request,
    response: Response,
    auth: AuthContext = Depends(require_auth),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> DocumentSummary:
    doc, share, perm = authorize_document_access(
        db, settings, request, doc_id=doc_id, user=auth.user
    )
    for k, v in NO_STORE_HEADERS.items():
        response.headers[k] = v
    owner_email = db.execute(select(User.email).where(User.id == doc.owner_id)).scalar_one()
    active_count = None
    if doc.owner_id == auth.user.id:
        now = datetime.now(timezone.utc)
        active_count = int(
            db.execute(
                select(func.count(DocumentShare.id)).where(
                    DocumentShare.document_id == doc.id,
                    DocumentShare.revoked_at.is_(None),
                    (DocumentShare.expires_at.is_(None)) | (DocumentShare.expires_at > now),
                )
            ).scalar_one()
        )
    return _to_summary(
        doc,
        is_owner=(doc.owner_id == auth.user.id),
        permission=perm,
        owner_email=owner_email,
        active_share_count=active_count,
        share=share,
    )


@router.patch("/{doc_id}", response_model=DocumentSummary)
def update_document_metadata(
    doc_id: uuid.UUID,
    payload: DocumentUpdateRequest,
    request: Request,
    auth: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> DocumentSummary:
    doc, _, _ = authorize_document_access(
        db, settings, request, doc_id=doc_id, user=auth.user, require_owner=True
    )
    if payload.title is not None:
        doc.title = payload.title.strip() or None
    if payload.description is not None:
        doc.description = payload.description.strip() or None

    entry = record_audit_event(
        db,
        settings,
        action="DOCUMENT_UPDATED",
        outcome="success",
        request_id=get_request_id(request),
        actor_user_id=auth.user.id,
        actor_role=auth.user.role,
        resource_type="document",
        resource_id=doc.id,
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(doc)
    write_audit_checkpoint(settings, entry)
    return _to_summary(doc, is_owner=True, permission="OWNER", owner_email=auth.user.email)


@router.delete("/{doc_id}")
def delete_document(
    doc_id: uuid.UUID,
    request: Request,
    auth: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> dict[str, str]:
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
    doc.deleted_at = now

    active_shares = (
        db.execute(
            select(DocumentShare).where(
                DocumentShare.document_id == doc.id,
                DocumentShare.revoked_at.is_(None),
            )
        )
        .scalars()
        .all()
    )
    for share in active_shares:
        share.revoked_at = now
        share.revoked_by = auth.user.id

    entry = record_audit_event(
        db,
        settings,
        action="DOCUMENT_DELETED",
        outcome="success",
        request_id=get_request_id(request),
        actor_user_id=auth.user.id,
        actor_role=auth.user.role,
        resource_type="document",
        resource_id=doc.id,
        ip_address=get_client_ip(request),
        details={"original_filename": doc.original_filename},
    )
    db.commit()
    write_audit_checkpoint(settings, entry)
    return {"status": "deleted"}


@router.get("/{doc_id}/view", response_model=DocumentViewManifest)
def view_document_manifest(
    doc_id: uuid.UUID,
    request: Request,
    response: Response,
    auth: AuthContext = Depends(require_auth),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> DocumentViewManifest:
    doc, share, perm = authorize_document_access(
        db, settings, request, doc_id=doc_id, user=auth.user, lock_share=True
    )
    owner_email = db.execute(select(User.email).where(User.id == doc.owner_id)).scalar_one()
    pages = (
        db.execute(
            select(DocumentPreview)
            .where(DocumentPreview.document_id == doc.id)
            .order_by(DocumentPreview.page_number.asc())
        )
        .scalars()
        .all()
    )

    entry = record_audit_event(
        db,
        settings,
        action="DOCUMENT_VIEWED",
        outcome="success",
        request_id=get_request_id(request),
        actor_user_id=auth.user.id,
        actor_role=auth.user.role,
        resource_type="document",
        resource_id=doc.id,
        ip_address=get_client_ip(request),
        details={"permission": perm},
    )
    db.commit()
    write_audit_checkpoint(settings, entry)

    for k, v in NO_STORE_HEADERS.items():
        response.headers[k] = v

    return DocumentViewManifest(
        document=_to_summary(
            doc,
            is_owner=(doc.owner_id == auth.user.id),
            permission=perm,
            owner_email=owner_email,
            share=share,
        ),
        page_urls=[f"/api/documents/{doc.id}/pages/{p.page_number}" for p in pages],
    )


@router.get("/{doc_id}/pages/{page_number}")
def get_document_preview_page(
    doc_id: uuid.UUID,
    page_number: int,
    request: Request,
    auth: AuthContext = Depends(require_auth),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    storage: StorageBackend = Depends(get_storage),
) -> Response:
    doc, _, perm = authorize_document_access(
        db, settings, request, doc_id=doc_id, user=auth.user, lock_share=True
    )
    preview = db.execute(
        select(DocumentPreview).where(
            DocumentPreview.document_id == doc.id,
            DocumentPreview.page_number == page_number,
        )
    ).scalar_one_or_none()
    if preview is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Preview page not found")

    try:
        clean_png = storage.get_preview(preview.storage_key)
    except StorageError as exc:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Preview unavailable") from exc

    watermarked = apply_viewer_watermark(clean_png, auth.user.email)
    entry = record_audit_event(
        db,
        settings,
        action="DOCUMENT_PAGE_VIEWED",
        outcome="success",
        request_id=get_request_id(request),
        actor_user_id=auth.user.id,
        actor_role=auth.user.role,
        resource_type="document",
        resource_id=doc.id,
        ip_address=get_client_ip(request),
        details={"page_number": page_number, "permission": perm},
    )
    db.commit()
    write_audit_checkpoint(settings, entry)

    headers = dict(NO_STORE_HEADERS)
    headers["Content-Disposition"] = f'inline; filename="page-{page_number}.png"'
    return Response(content=watermarked, media_type="image/png", headers=headers)


@router.get("/{doc_id}/download")
def download_document(
    doc_id: uuid.UUID,
    request: Request,
    auth: AuthContext = Depends(require_auth),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    storage: StorageBackend = Depends(get_storage),
) -> StreamingResponse:
    # Hold FOR SHARE lock on active DocumentShare until storage stream opens and audit commits.
    # Limitation: once bytes are written to the HTTP/TCP socket, already-delivered bytes cannot be recalled.
    doc, _, perm = authorize_document_access(
        db,
        settings,
        request,
        doc_id=doc_id,
        user=auth.user,
        require_download=True,
        lock_share=True,
    )
    try:
        stream = storage.iter_original(doc.storage_key)
        first_chunk = next(stream, None)
    except StorageError as exc:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="File unavailable") from exc

    entry = record_audit_event(
        db,
        settings,
        action="DOCUMENT_DOWNLOADED",
        outcome="success",
        request_id=get_request_id(request),
        actor_user_id=auth.user.id,
        actor_role=auth.user.role,
        resource_type="document",
        resource_id=doc.id,
        ip_address=get_client_ip(request),
        details={"permission": perm, "original_filename": doc.original_filename},
    )
    db.commit()
    write_audit_checkpoint(settings, entry)

    def _body_chunks() -> Iterator[bytes]:
        if first_chunk is not None:
            yield first_chunk
        yield from stream

    safe_name = sanitize_filename(doc.original_filename)
    headers = dict(NO_STORE_HEADERS)
    headers["Content-Disposition"] = f'attachment; filename="{safe_name}"'
    return StreamingResponse(_body_chunks(), media_type=doc.content_type, headers=headers)
