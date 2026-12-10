# TrustVault — Secure Document Sharing Platform

**TrustVault** is a zero-trust, server-enforced document-sharing platform built for the **Snovasys Fresher Hiring Challenge 2026**.

## Core Security Guarantees
- **G1 — No Unauthorized Access**: Every document, preview page, share list, and audit query is authorized on the server against PostgreSQL on every request (`authorize_document_access()`). Uploaded files are stored privately (never in a static/public folder).
- **G2 — Immediate Revocation**: Revoking a share updates `document_shares.revoked_at` in PostgreSQL and immediately denies `/view`, `/pages/{n}`, `/download`, and metadata requests with `Cache-Control: no-store`. Sensitive document reads acquire PostgreSQL `SELECT ... FOR SHARE` locks on active share rows to serialize access checks against concurrent revocation, and `/download` streams originals in chunks via `StreamingResponse`. *(Limitation: once HTTP/TCP bytes are already delivered to the client socket/disk, they cannot be remotely recalled.)*
- **G3 — Permission Levels Enforced Server-Side**: `VIEW` grants inline watermarked PNG page previews only; `/download` returns `403 Forbidden` for `VIEW`-only recipients.
- **G4 — Owner-Only Control**: Only a document's owner can edit document metadata (`PATCH /api/documents/{id}`) or grant new shares (`POST /api/documents/{id}/shares`). Authorized administrators can list shares, revoke shares, and soft-delete documents for moderation, but cannot read, download, edit, or grant new shares on another user's private document. `trustvault_app` cannot write `users.role`.
- **G5 — Complete, Tamper-Evident Audit Trail**: Security-relevant actions (including `DOCUMENT_PAGE_VIEWED` on `/pages/{n}` and `ADMIN_CREATED`/`USER_PROMOTED` in `scripts/create_admin.py`) write gapless (`seq = 1..N`) HMAC-SHA256 hash-chained records to `audit_logs`, protected by least-privilege grants, database `BEFORE UPDATE/DELETE/TRUNCATE` triggers, admin-only streaming verification (`GET /api/audit/verify`), and `scripts/verify_audit.py` (with `--require-checkpoints` external checkpoint cross-verification).

---

## Architecture

- **Single Public Origin** (`backend/app/main.py`):
  - `/` → Built React + TypeScript SPA (`frontend/dist`, 14 pages including `/forgot-password` and `/reset-password`)
  - `/api/*` → FastAPI REST API
  - `/docs`, `/redoc`, `/openapi.json` → Enabled in development, disabled (`404`) when `ENVIRONMENT=production`
  - Security headers: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `Content-Security-Policy` (applied outside dev `/docs`/`/redoc`), and production `Strict-Transport-Security`.
- **Authentication, Lockout & Password Reset** (`backend/app/api/routes/auth.py`, `backend/app/services/email.py`):
  - Argon2id password hashing, SHA-256 hashed server-side sessions (`tv_session` `HttpOnly` cookie + `X-CSRF-Token`), and session rotation on login/register/password change.
  - 5 failed logins lock an account for 15 minutes; sliding-window per-IP rate limiting protects `/register`, `/login`, `/forgot-password`, and `/reset-password`.
  - **Forgot Password & Reset Password** (`/forgot-password`, `/reset-password`, `POST /api/auth/forgot-password`, `POST /api/auth/reset-password`): Uses SMTP email delivery, stores only SHA-256 token hashes in `password_reset_tokens` (single-use, default 30-minute expiry), dispatches emails via `BackgroundTasks` with silent per-email cooldown to avoid timing/enumeration leaks, clears temporary lockouts, and revokes all active sessions upon reset.
- **Isolated Preview Rendering** (`backend/app/services/documents.py`, `backend/app/services/render_worker.py`):
  - Untrusted PDF/image preview rendering runs asynchronously in a single-shot subprocess with environment secrets stripped, wall-clock timeout enforcement (`RENDER_TIMEOUT_SECONDS`), and POSIX `RLIMIT_CPU`/`RLIMIT_AS` limits (`RENDER_CPU_SECONDS`, `RENDER_MEMORY_LIMIT_MB` on Linux/Docker).
- **Database** (`backend/db_setup/roles.sql`, `backend/alembic/versions/0001`–`0003`):
  - PostgreSQL 18 with 3 least-privilege roles: `trustvault_owner` (migrations/admin CLI), `trustvault_app` (runtime web app, verified at startup by `verify_database_role()`), and `trustvault_audit_reader` (read-only audit verifier).
  - Migrations: `0001_initial_schema.py`, `0002_profile_and_document_metadata.py`, and `0003_password_reset_tokens.py` (adds `password_reset_tokens` with `SELECT`/`INSERT`/`UPDATE(used_at, revoked_at)` grants only).
- **Private Storage** (`backend/app/services/storage.py`):
  - `LocalStorageBackend` for local development and automated tests.
  - `R2StorageBackend` (Cloudflare R2 via `boto3` S3 API) for production with no public ACLs or public URLs.

---

## Local Development Setup

### 1. Database & Roles (PostgreSQL 18)
Run `roles.sql` once as PostgreSQL superuser (`postgres`), set passwords, and run migrations:
```powershell
psql -U postgres -f backend/db_setup/roles.sql
# Set passwords for trustvault_owner, trustvault_app, trustvault_audit_reader in psql
```

### 2. Backend Environment & Migrations
```powershell
cd backend
cp .env.example .env
cp .env.migration.example .env.migration
# Fill in credentials and 3 unique >=32-char random keys in .env and .env.migration.
# For local HTTP (http://127.0.0.1:8000), set COOKIE_SECURE=false.
# Configure EMAIL_PROVIDER=smtp (with SMTP_HOST, SMTP_PORT, SMTP_USERNAME, SMTP_PASSWORD, SMTP_FROM_EMAIL) or EMAIL_PROVIDER=resend (with RESEND_API_KEY, SMTP_FROM_EMAIL), plus APP_BASE_URL, for Forgot Password emails.
# Keep TRUSTED_PROXY_IPS=[] locally unless behind a known reverse proxy.
.\.venv\Scripts\alembic.exe upgrade head
.\.venv\Scripts\python.exe -m scripts.check_db
```

### 3. Build Frontend & Run Unified Server
```powershell
cd frontend
npm install
npm run build

cd ..\backend
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000
```
Open `http://127.0.0.1:8000`. (For hot-reloading UI dev, run `npm run dev` in `frontend/` alongside `uvicorn` on port `8000`.)

### 4. Isolated Test Database & Automated Tests
Tests **refuse** to run against the development or production database (`conftest.py` verifies `TEST_APP_DATABASE_URL` and `TEST_MIGRATION_DATABASE_URL` target a dedicated `*test*` database).

1. Create the isolated test database and migrate it once:
```powershell
psql -U postgres -f backend/db_setup/test_db.sql
cd backend
cp .env.test.example .env.test
# Fill in TEST_APP_DATABASE_URL, TEST_MIGRATION_DATABASE_URL, and optional TEST_AUDIT_READER_DATABASE_URL
$env:MIGRATION_DATABASE_URL = "<your TEST_MIGRATION_DATABASE_URL>"
.\.venv\Scripts\alembic.exe upgrade head
Remove-Item Env:MIGRATION_DATABASE_URL
```
2. Run the test suite:
```powershell
cd backend
.\.venv\Scripts\pytest.exe -v
```
*(In the latest local run on Windows against an isolated PostgreSQL 18 test database, all 95 tests passed. Note that SMTP email delivery in `pytest` uses an in-memory stub, `R2StorageBackend` uses a mocked S3 client, and POSIX `RLIMIT_CPU`/`RLIMIT_AS` in `render_worker.py` is only enforced on Linux/POSIX hosts.)*

### 5. Audit Chain & Checkpoint Verification
```powershell
cd backend
.\.venv\Scripts\python.exe -m scripts.verify_audit
# To require and cross-check external signed checkpoints (audit_checkpoints.jsonl):
.\.venv\Scripts\python.exe -m scripts.verify_audit --require-checkpoints
```

---

## Production Deployment (Render + Neon + Cloudflare R2)

1. **Neon PostgreSQL**: Run `backend/db_setup/roles_neon.sql`, set role passwords, and run `alembic upgrade head` using `MIGRATION_DATABASE_URL` (`trustvault_owner`).
2. **Cloudflare R2**: Create a private bucket (public access disabled) and generate an API token with object read/write permissions.
3. **Render Web Service**: Connect the repository using `render.yaml` / `Dockerfile` (runs as non-root user `trustvault` with `--proxy-headers`). Configure all `sync: false` secrets and environment variables (`ENVIRONMENT=production`, `COOKIE_SECURE=true`, `STORAGE_BACKEND=r2`, `APP_DATABASE_URL`, `AUDIT_*` keys, `R2_*` credentials, `APP_BASE_URL`, `TRUSTED_PROXY_IPS`, and `FORWARDED_ALLOW_IPS` if behind Render's proxy). For password-reset emails on Render's Free Tier (which blocks outbound SMTP ports `25`, `465`, and `587`), set `EMAIL_PROVIDER=resend`, `RESEND_API_KEY`, and `SMTP_FROM_EMAIL` (for example `onboarding@resend.dev` for testing to your own Resend account email, or an address on your verified Resend domain) to send via Resend's HTTPS REST API over port `443` (or configure `SMTP_*` with `EMAIL_PROVIDER=smtp` on paid instances). Note that `APP_BASE_URL` is **required** in production whenever email delivery (`EMAIL_PROVIDER=resend` or `SMTP_HOST`) is configured, and on Render's `512 MB` free tier you should tune `RENDER_MEMORY_LIMIT_MB` (e.g., `256`) and ship `audit_checkpoints.jsonl` off-host because container disk is ephemeral.
4. **Live Acceptance Verification (Not Yet Verified Locally)**: After deploying to Render/Neon/R2, verify `/api/health`, confirm `/docs` returns `404`, test cross-user sharing/revocation and password reset emails over HTTPS, and confirm R2 bucket objects are unreachable publicly.
