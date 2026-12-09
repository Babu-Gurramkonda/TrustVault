from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, EmailStr, Field


class DocumentSummary(BaseModel):
    id: uuid.UUID
    owner_id: uuid.UUID
    owner_email: str | None = None
    title: str | None
    description: str | None
    original_filename: str
    content_type: str
    size_bytes: int
    sha256: str
    preview_status: str
    page_count: int | None
    created_at: datetime
    is_owner: bool
    permission: Literal["OWNER", "VIEW", "DOWNLOAD"]
    active_share_count: int | None = None
    share_id: uuid.UUID | None = None
    share_expires_at: datetime | None = None


class DocumentUpdateRequest(BaseModel):
    title: str | None = Field(default=None, max_length=200)
    description: str | None = Field(default=None, max_length=2000)


class DocumentViewManifest(BaseModel):
    document: DocumentSummary
    page_urls: list[str]


class ShareCreateRequest(BaseModel):
    email: EmailStr
    permission: Literal["VIEW", "DOWNLOAD"]
    expires_at: datetime | None = None


class ShareRecord(BaseModel):
    id: uuid.UUID
    document_id: uuid.UUID
    document_filename: str | None = None
    document_title: str | None = None
    shared_with_user_id: uuid.UUID
    shared_with_email: str
    shared_with_name: str
    permission: Literal["VIEW", "DOWNLOAD"]
    granted_by: uuid.UUID
    granted_at: datetime
    expires_at: datetime | None
    revoked_at: datetime | None
    revoked_by: uuid.UUID | None
    is_active: bool


class AuditLogEntryOut(BaseModel):
    seq: int
    occurred_at: datetime
    request_id: uuid.UUID | None
    actor_user_id: uuid.UUID | None
    actor_email: str | None = None
    actor_name: str | None = None
    actor_role: str | None
    action: str
    resource_type: str | None
    resource_id: uuid.UUID | None
    resource_label: str | None = None
    outcome: str
    reason_code: str | None
    ip_address: str | None
    details: str | None
    prev_hash: str
    entry_hash: str


class AuditVerificationOut(BaseModel):
    valid: bool
    total_entries: int
    last_seq: int | None
    last_entry_hash: str | None
    broken_at_seq: int | None
    reason: str | None
