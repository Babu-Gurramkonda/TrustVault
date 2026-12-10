# TrustVault — Secure Document Sharing Platform

**TrustVault** is a zero-trust, server-enforced document-sharing platform built for the **Snovasys Fresher Hiring Challenge 2026**.

- **Live Application:** https://trustvault-ixei.onrender.com
- **GitHub Repository:** https://github.com/Babu-Gurramkonda/TrustVault

Every permission, download restriction, session timeout, and audit log entry is enforced on the **FastAPI + PostgreSQL backend**—never trusted to the browser UI.

---

## Core Security Guarantees (Problem Statement Alignment)

- **G1 — No Unauthorized Access**: Every document, preview page, share list, and audit query checks ownership or an active share row in PostgreSQL (`authorize_document_access()`). Files are stored in private directories or private object storage (never in static/public folders).
- **G2 — Immediate Revocation**: Revoking a share sets `document_shares.revoked_at` in PostgreSQL and immediately blocks `/view`, `/pages/{n}`, `/download`, and metadata routes. All sensitive endpoints send `Cache-Control: no-store`. Reads acquire PostgreSQL `SELECT ... FOR SHARE` row locks to serialize access checks against concurrent revocation, and `/download` streams chunks via `StreamingResponse`. *(Honest limitation: bytes already delivered over the network to a user's browser or disk cannot be remotely recalled.)*
- **G3 — Permission Levels Enforced Server-Side**: `VIEW` access renders inline watermarked PNG previews (`TrustVault • viewer_email`) only; `GET /api/documents/{id}/download` enforces `require_download=True` and returns `403 Forbidden` to `VIEW`-only recipients.
- **G4 — Owner-Only Control**: Only the document owner can edit document details (`PATCH /api/documents/{id}`) or grant shares (`POST /api/documents/{id}/shares`). Administrators can list shares, revoke shares, and soft-delete documents for moderation, but cannot read, download, edit, or share another user's private documents. The runtime DB role (`trustvault_app`) cannot modify `users.role`.
- **G5 — Complete, Tamper-Evident Audit Trail**: Upload, share, revoke, metadata view, individual preview page views (`DOCUMENT_PAGE_VIEWED`), downloads, login/failed login, password resets, inactivity logouts, and admin CLI promotions (`scripts/create_admin.py`) write gapless (`seq = 1..N`) HMAC-SHA256 hash-chained records to `audit_logs`, protected by least-privilege PostgreSQL grants, immutable `BEFORE UPDATE/DELETE/TRUNCATE` triggers, admin-only streaming verification (`GET /api/audit/verify`), and external signed checkpoints (`scripts/verify_audit.py --require-checkpoints`).

---

## Architecture & Implemented Features

### 1. Single-Origin Web App (`backend/app/main.py` & `frontend/`)
- `/` → Built React + TypeScript SPA (`frontend/dist`, **14 pages**: Login, Register, Forgot Password, Reset Password, Dashboard, My Documents, Upload Document, Shared With Me, Shared By Me, Share Document, Document Details, Audit Logs, Profile, Account Security).
- `/api/*` → FastAPI REST API (unknown `/api/*` routes return JSON `404`, never SPA HTML).
- `/docs`, `/redoc`, `/openapi.json` → Enabled in development; explicitly return `404` when `ENVIRONMENT=production`.
- **Security Headers**: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `Content-Security-Policy`, and production `Strict-Transport-Security`.
- **User Interface**:
  - **Dark Mode** (default) and **Light Mode** (`tv_theme` saved in `localStorage`).
  - Collapsible left sidebar rail, top-right auto-dismissing success toast notifications, multi-file drag-and-drop uploads, file-type icons, audit filtering (by filename, user name/email, action, outcome, and date range + pagination), and user-friendly device/browser/OS labels on **Account Security**.

### 2. Authentication, Sessions & 15-Minute Inactivity Timeout (`backend/app/api/routes/auth.py`, `backend/app/api/deps.py`)
- **Password Policy**: Minimum 8 characters with uppercase, lowercase, number, and special character, validated both in the React live checklist (`PasswordStrengthChecklist`) and on the backend (`_validate_password_strength`), hashed with **Argon2id**.
- **Server-Side Sessions**: Opaque random session tokens and CSRF tokens stored as SHA-256 hashes in PostgreSQL (`tv_session` `HttpOnly`, `SameSite=Lax`, `Secure` in production + `X-CSRF-Token`), rotated on login, registration, and password change. Tokens are never stored in `localStorage`.
- **15-Minute Inactivity Timeout (Backend + Multi-Tab Sync)**:
  - Backend rejects any session idle for `SESSION_IDLE_TIMEOUT_MINUTES=15` (and caps total lifetime at `SESSION_ABSOLUTE_TIMEOUT_HOURS=12`).
  - Passive checks (`GET /api/auth/me?touch=false` on tab resume) verify session state without extending `last_seen_at`.
  - Frontend warns 1 minute before expiry (`"Your session will expire in 1 minute due to inactivity."`) with a **Stay Logged In** action (`POST /api/auth/keepalive`), synchronizes activity/logout across tabs (`BroadcastChannel` + `localStorage`), and redirects expired users to `/login` with `"You have been logged out due to inactivity. Please log in again."`.
- **Lockout, Rate Limits & Password Reset**:
  - 5 failed logins lock an account for 15 minutes; sliding-window per-IP rate limiting (`429`) protects `/register`, `/login`, `/forgot-password`, and `/reset-password`.
  - **Forgot / Reset Password** (`backend/app/services/email.py`) supports **Brevo HTTPS Transactional Email API** (`EMAIL_PROVIDER=brevo`, works on Render Free Tier) and **SMTP** (`EMAIL_PROVIDER=smtp`). Stores single-use SHA-256 reset tokens (`30`-minute expiry), uses identical `200` responses + background dispatch + per-email cooldown to prevent timing/enumeration leaks, clears lockouts, and revokes all sessions on reset.

### 3. Supported Document Formats & Isolated Preview Rendering (`backend/app/services/documents.py`, `render_worker.py`)
- **18 Supported Formats** (up to `25 MB` per file):
  - PDF (`.pdf`)
  - Word & Rich Text (`.doc`, `.docx`, `.odt`, `.rtf`)
  - Text & Markdown (`.txt`, `.md`)
  - Spreadsheets (`.xls`, `.xlsx`, `.csv`, `.ods`)
  - Presentations (`.ppt`, `.pptx`, `.odp`)
  - Images (`.jpg`, `.jpeg`, `.png`, `.webp`)
- **Content Validation**: Server validates actual file signatures and internal structures (ZIP container bounds & OOXML/ODF entries, OLE2 compound streams for `.doc/.xls/.ppt`, RTF header checks, UTF-8 text checks rejecting binary/executable headers, and Pillow image format verification)—never trusting browser MIME types alone.
- **Subprocess Rendering**: `.pdf` and raster image previews render asynchronously in a single-shot worker subprocess (`render_worker.py`) with secrets stripped, wall-clock timeout (`RENDER_TIMEOUT_SECONDS`), pixel/page caps, and POSIX `RLIMIT_CPU`/`RLIMIT_AS` limits on Linux/Docker. *(Office and text documents are stored securely for `DOWNLOAD` sharing rather than converted to PNG previews. No external antivirus scanner is currently integrated.)*

### 4. PostgreSQL Least-Privilege Roles & Private Object Storage
- **Database Roles** (`backend/db_setup/roles.sql`, `roles_neon.sql`, `backend/alembic/versions/0001`–`0004`):
  - `trustvault_owner`: Runs Alembic migrations (`0001_initial_schema.py`, `0002_profile_and_document_metadata.py`, `0003_password_reset_tokens.py`, `0004_expand_document_content_types.py`) and admin CLI (`scripts/create_admin.py`).
  - `trustvault_app`: Runtime web role (verified at startup by `verify_database_role()`), denied `DELETE`, denied `audit_logs` modifications, and denied writes to `users.role`.
  - `trustvault_audit_reader`: Strictly read-only role for offline audit verification (`scripts/verify_audit.py`).
- **Private Storage** (`backend/app/services/storage.py`):
  - `LocalStorageBackend` (dev/tests) and S3-compatible object storage (`R2StorageBackend` configured for **Backblaze B2** private buckets using Signature v4, path-style addressing, configurable `R2_ENDPOINT_URL`/`R2_REGION`, and `when_required` checksum configuration, with zero public ACLs).

---

## Local Development Setup

### 1. Create Database & Roles (PostgreSQL 18)
Run `roles.sql` once as PostgreSQL superuser (`postgres`):
```powershell
psql -U postgres -f backend/db_setup/roles.sql
# Set passwords for trustvault_owner, trustvault_app, and trustvault_audit_reader in psql
```

### 2. Configure Backend & Run Migrations
```powershell
cd backend
cp .env.example .env
cp .env.migration.example .env.migration
# Fill in credentials and 3 unique >=32-char random keys in .env and .env.migration.
# For local HTTP (http://127.0.0.1:8000), set COOKIE_SECURE=false.
# Configure EMAIL_PROVIDER (smtp or brevo) + credentials + APP_BASE_URL for Forgot Password emails.
# Keep TRUSTED_PROXY_IPS=[] locally unless running behind a known reverse proxy.
.\.venv\Scripts\alembic.exe upgrade head
.\.venv\Scripts\python.exe -m scripts.check_db
```

### 3. Build Frontend & Start Unified Server
```powershell
cd frontend
npm install
npm run build

cd ..\backend
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000
```
Open `http://127.0.0.1:8000`. *(For hot-reloading UI development, run `npm run dev` in `frontend/` alongside `uvicorn`.)*

### 4. Isolated Test Database & Automated Checks
Tests **refuse** to run against the development or production database (`conftest.py` enforces a dedicated `*test*` DB in `.env.test`).

1. Set up and migrate the isolated test database once:
```powershell
psql -U postgres -f backend/db_setup/test_db.sql
cd backend
cp .env.test.example .env.test
# Fill in TEST_APP_DATABASE_URL, TEST_MIGRATION_DATABASE_URL, and optional TEST_AUDIT_READER_DATABASE_URL
$env:MIGRATION_DATABASE_URL = "<your TEST_MIGRATION_DATABASE_URL>"
.\.venv\Scripts\alembic.exe upgrade head
Remove-Item Env:MIGRATION_DATABASE_URL
```
2. Run backend tests & frontend checks:
```powershell
cd backend
.\.venv\Scripts\pytest.exe -v

cd ..\frontend
npm run typecheck
npm run build
```
*(Latest verified local run against isolated PostgreSQL 18 `trustvault_test`: **115/115 pytest tests passed**, `npm run typecheck` passed, and `npm run build` passed. Note that S3 storage and Brevo/SMTP email calls in `pytest` use mocked clients/stubs, and POSIX `RLIMIT_CPU`/`RLIMIT_AS` in `render_worker.py` only apply on Linux/Docker.)*

### 5. Offline Audit Chain & Checkpoint Verification
```powershell
cd backend
.\.venv\Scripts\python.exe -m scripts.verify_audit
# Cross-check database rows against external signed checkpoints (audit_checkpoints.jsonl):
.\.venv\Scripts\python.exe -m scripts.verify_audit --require-checkpoints
```

---

## Production Deployment (Render + Neon PostgreSQL + Backblaze B2)

1. **Neon PostgreSQL**: Run `backend/db_setup/roles_neon.sql`, set role passwords, and run `alembic upgrade head` using `MIGRATION_DATABASE_URL` (`trustvault_owner`).
2. **Backblaze B2 Private Bucket (S3-Compatible Storage)**: Create a **private** Backblaze B2 bucket (all public access disabled) and an application key scoped strictly to that bucket. Configure the S3-compatible environment variables in Render (`R2_ENDPOINT_URL` = your Backblaze B2 S3 endpoint, `R2_BUCKET_NAME`, `R2_REGION` = your B2 region such as `us-east-005`, `R2_ACCESS_KEY_ID`, and `R2_SECRET_ACCESS_KEY`). *(The `R2_*` variable names are retained in config/render setup for S3-compatible Backblaze B2 credentials.)*
3. **Render Web Service (`render.yaml` / `Dockerfile`)**:
   - Deployed at https://trustvault-ixei.onrender.com, running as non-root user `trustvault` with `--proxy-headers`.
   - Set all required `sync: false` secrets (`APP_DATABASE_URL`, three `AUDIT_*` keys, `R2_*` Backblaze B2 settings, `APP_BASE_URL`, `TRUSTED_PROXY_IPS`).
   - **Email on Render Free Tier**: Outbound SMTP ports (`25`, `465`, `587`) are blocked on Render Free services, so set `EMAIL_PROVIDER=brevo`, `BREVO_API_KEY`, `BREVO_SENDER_NAME`, a verified `BREVO_SENDER_EMAIL`, and `APP_BASE_URL`. (`APP_BASE_URL` is mandatory in production when email delivery is configured.)
   - **Free Tier Notes**: Tune `RENDER_MEMORY_LIMIT_MB` (e.g., `256`) on `512 MB` instances, and forward `audit_checkpoints.jsonl` off-container because Render container disk is ephemeral.
4. **Live Verification Checklist**: After each production deploy, verify `/api/health`, confirm `/docs` returns `404`, test document upload/share/revocation/15-minute idle expiration over HTTPS, test Forgot Password delivery, and confirm Backblaze B2 objects are unreachable without backend auth. *(Mocked Backblaze B2 S3 and Brevo unit tests pass locally; live end-to-end storage behavior should be verified directly against the deployed bucket.)*
