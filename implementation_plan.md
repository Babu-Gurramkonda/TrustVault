# TrustVault — Unified Implementation Plan

This repository implements **TrustVault** in a single unified codebase (`backend/`, `frontend/`, `Dockerfile`, `render.yaml`, `THREATS.md`, `PROMPTS.md`, `README.md`, `TRUSTVAULT_AUDIT_REPORT.md`) without separate milestone directories.

## Architecture Summary
- **Single Render Web Service**: FastAPI serves `/api/*` and the built React + TypeScript SPA (`frontend/dist`, 14 pages) at `/`. API docs (`/docs`, `/redoc`, `/openapi.json`) are disabled in `production`. Security middleware enforces `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `Content-Security-Policy` (except dev `/docs`/`/redoc`), and production `Strict-Transport-Security`.
- **PostgreSQL 3-Role Foundation**: `trustvault_owner` (Alembic migrations & `scripts/create_admin.py`), `trustvault_app` (limited runtime role verified at startup), `trustvault_audit_reader` (read-only audit verification).
- **Migrations**:
  - `0001_initial_schema.py` (core tables, least-privilege grants, append-only audit triggers)
  - `0002_profile_and_document_metadata.py` (`users.full_name`, `users.updated_at`, `documents.title`, `documents.description`)
  - `0003_password_reset_tokens.py` (`password_reset_tokens` table with SHA-256 token hash constraints and `SELECT`/`INSERT`/`UPDATE(used_at, revoked_at)` grants for `trustvault_app`)
- **Storage & Rendering**: `StorageBackend` supporting `LocalStorageBackend` (dev/tests) and `R2StorageBackend` (Cloudflare R2 private bucket in production), with chunked `StreamingResponse` downloads (`iter_original`) and isolated single-shot subprocess rendering (`app/services/render_worker.py`) enforcing timeout and POSIX resource limits.
- **Security**: Argon2id password hashing, opaque SHA-256 DB sessions with `HttpOnly`/`SameSite=Lax`/`Secure` cookies, session rotation on login/register/password change, CSRF validation (`X-CSRF-Token`), login lockout (5 failures / 15 minutes), sliding-window per-IP rate limiting + silent per-email forgot-password cooldown, `TRUSTED_PROXY_IPS`-validated `X-Forwarded-For`, magic-byte upload validation, watermarked PNG previews, `SELECT ... FOR SHARE` revocation serialization with `Cache-Control: no-store`, and HMAC-SHA256 hash-chained `audit_logs` with admin-only streaming `/api/audit/verify` and `verify_audit_checkpoints()`.

## Completed Milestones
- **Milestone 1**: Config cross-platform path validation, PostgreSQL 18 roles & migration `0001` verified.
- **Milestone 2**: FastAPI foundation, migration `0002`, `LocalStorageBackend` & `R2StorageBackend`.
- **Milestone 3**: Argon2id auth, registration, login (lockout + session fixation protection), logout, CSRF, profile & security settings (password rotation + session revocation).
- **Milestone 4**: Magic-byte upload validation, PDF/image preview rendering, per-viewer watermarking, private storage.
- **Milestone 5**: Document sharing (`VIEW` / `DOWNLOAD`), `Shared With Me` / `Shared By Me`, server-side permission enforcement.
- **Milestone 6**: Immediate revocation & owner-only soft-delete preserving audit history.
- **Milestone 7**: Transactional HMAC-SHA256 hash-chained audit logging, owner/admin scoping, audit verification, and tamper-detection tests.
- **Milestone 8**: Complete 14-page React + TypeScript SaaS frontend (including `ForgotPasswordPage.tsx` and `ResetPasswordPage.tsx`) built into `frontend/dist` and served by FastAPI.
- **Milestone 9**: Password reset (`0003`), security audit (`TRUSTVAULT_AUDIT_REPORT.md`), and coordinated hardening: isolated subprocess renderer (`render_worker.py`), admin-only streaming `/api/audit/verify`, `DOCUMENT_PAGE_VIEWED` + `create_admin.py` auditing, owner-only `POST /shares`, `FOR SHARE` row locking + streaming downloads, auth rate limiting, `TRUSTED_PROXY_IPS`, CSP/HSTS, `verify_audit_checkpoints()`, and isolated test DB (`backend/db_setup/test_db.sql`, `backend/.env.test.example`). Latest isolated Windows PostgreSQL 18 run: **95 passed, 0 failed** (`29/29` unit tests in `test_config.py` + `test_storage.py` also re-verified independently).
- **Milestone 10 (Next — User Action Required / Not Yet Verified)**: Push to private GitHub repo (`Babu-Gurramkonda/TrustVault`), provision Neon DB + Cloudflare R2 bucket, configure Render + SMTP + `APP_BASE_URL` + `TRUSTED_PROXY_IPS` / `FORWARDED_ALLOW_IPS`, verify POSIX `RLIMIT_CPU`/`RLIMIT_AS` inside the Linux Docker container, and execute live production acceptance testing.
