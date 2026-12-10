from __future__ import annotations

import re
import uuid
from datetime import datetime

from pydantic import BaseModel, EmailStr, Field, field_validator

_RE_UPPER = re.compile(r"[A-Z]")
_RE_LOWER = re.compile(r"[a-z]")
_RE_DIGIT = re.compile(r"[0-9]")
_RE_SPECIAL = re.compile(r"[^A-Za-z0-9\s]")


def _validate_password_strength(value: str) -> str:
    if len(value) < 8:
        raise ValueError("Password must be at least 8 characters long")
    if len(value) > 128:
        raise ValueError("Password must not exceed 128 characters")
    if value.strip() != value or not value.strip():
        raise ValueError("Password must not start or end with whitespace")
    if not _RE_UPPER.search(value):
        raise ValueError("Password must include at least one uppercase letter")
    if not _RE_LOWER.search(value):
        raise ValueError("Password must include at least one lowercase letter")
    if not _RE_DIGIT.search(value):
        raise ValueError("Password must include at least one number")
    if not _RE_SPECIAL.search(value):
        raise ValueError("Password must include at least one special character")
    return value


class RegisterRequest(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=1, max_length=120)
    password: str

    @field_validator("full_name")
    @classmethod
    def _clean_name(cls, value: str) -> str:
        cleaned = " ".join(value.split())
        if not cleaned:
            raise ValueError("Full name cannot be blank")
        return cleaned

    @field_validator("password")
    @classmethod
    def _check_pw(cls, value: str) -> str:
        return _validate_password_strength(value)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class UserPublic(BaseModel):
    id: uuid.UUID
    email: str
    full_name: str
    role: str
    is_active: bool
    created_at: datetime
    updated_at: datetime


class AuthResponse(BaseModel):
    user: UserPublic
    csrf_token: str
    idle_timeout_minutes: int = 15


class SessionKeepAliveResponse(BaseModel):
    status: str
    idle_timeout_minutes: int
    last_seen_at: datetime
    expires_at: datetime


class ProfileUpdateRequest(BaseModel):
    full_name: str = Field(min_length=1, max_length=120)

    @field_validator("full_name")
    @classmethod
    def _clean_name(cls, value: str) -> str:
        cleaned = " ".join(value.split())
        if not cleaned:
            raise ValueError("Full name cannot be blank")
        return cleaned


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str

    @field_validator("new_password")
    @classmethod
    def _check_pw(cls, value: str) -> str:
        return _validate_password_strength(value)


class ForgotPasswordRequest(BaseModel):
    email: EmailStr


class ResetPasswordRequest(BaseModel):
    token: str = Field(min_length=16, max_length=256)
    new_password: str

    @field_validator("token")
    @classmethod
    def _clean_token(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 16:
            raise ValueError("Invalid password reset token")
        return cleaned

    @field_validator("new_password")
    @classmethod
    def _check_pw(cls, value: str) -> str:
        return _validate_password_strength(value)


class StatusMessageResponse(BaseModel):
    message: str


class SessionSummary(BaseModel):
    id: uuid.UUID
    created_at: datetime
    last_seen_at: datetime
    expires_at: datetime
    revoked_at: datetime | None
    ip_address: str | None
    user_agent: str | None
    is_current: bool
