# AI Prompt & Mistake Log (`PROMPTS.md`)

An honest, chronological record of how AI tools were used to build, harden, and refine **TrustVault**, what mistakes or gaps surfaced during audits and testing, and how each issue was fixed and verified.

---

## Quick Alignment With the Problem Statement

| Problem Statement Requirement | Related Entries |
|---|---|
| **G1 — No Unauthorised Access & Single-Origin Serving** | Entries 5, 6 |
| **G2 — Immediate Revocation & Preview Cache Safety** | Entries 4, 9 |
| **G3 — Permission Enforcement (`VIEW` vs `DOWNLOAD`)** | Entry 3 |
| **G4 — Owner-Only Control & Admin Boundaries** | Entries 3, 9 |
| **G5 — Tamper-Evident Audit Trail & Verification** | Entries 2, 8, 9, 12 |
| **Auth, Strong Passwords, Session Timeout & Password Reset** | Entries 7, 9, 11, 14, 15, 16 |
| **Multi-Format Upload, Storage & Cross-Platform Safety** | Entries 1, 9, 12, 13 |
| **UI Consistency, Theme & Account Security UX** | Entries 10, 11, 15, 16 |

---

## Chronological Development & Fix Log

### Entry 1 — 2026-12-06 — Storage Path Validation Across Windows and Linux
- **Goal**: Validate `ORIGINALS_DIR`, `PREVIEWS_DIR`, and `AUDIT_CHECKPOINT_PATH` in `backend/app/core/config.py` so relative or traversal paths fail startup while Linux defaults (`/var/lib/trustvault/...`) still load cleanly.
- **AI Mistake / Gap**: Used `PurePath(value).is_absolute()`. On Windows, `PurePath` evaluates `/var/lib/trustvault/originals` as relative (missing a drive letter), breaking config tests locally.
- **How It Was Fixed & Verified**: Updated `_paths_must_be_absolute()` in `backend/app/core/config.py` to accept POSIX absolute paths cleanly while blocking `..` traversal in both POSIX and Windows paths. Verified in `backend/tests/test_config.py`.
- **Commit**: `ac823e1`

### Entry 2 — 2026-12-06 — Audit Trail Atomicity & Post-Commit Checkpointing (G5)
- **Goal**: Write one HMAC-SHA256 hash-chained row per security action in `audit_logs` and append an external signed checkpoint line via `backend/app/services/audit.py`.
- **AI Mistake / Gap**: Initially wrote the external checkpoint line after `db.flush()`—before PostgreSQL `db.commit()`. Rolled-back requests (and `pytest` savepoints) left phantom entries in the external checkpoint file.
- **How It Was Fixed & Verified**: Split external writes into `write_audit_checkpoint()`, called strictly **after** `db.commit()` (and skipped when `environment == "test"`). Verified with `test_audit_tamper_detection_catches_direct_database_modification`.
- **Commit**: `ac823e1`

### Entry 3 — 2026-12-06 — Permission Upgrades & Unique Active Share Constraint (G3, G4)
- **Goal**: Allow a document owner to upgrade/change a recipient's share permission (`VIEW` ↔ `DOWNLOAD`) via `POST /api/documents/{id}/shares` while preserving share history.
- **AI Mistake / Gap**: Early code either tried an in-place `UPDATE` on `document_shares.permission` (blocked by PostgreSQL column grants for `trustvault_app`) or inserted a duplicate active row (`UniqueViolation` on `uq_document_shares_one_active`).
- **How It Was Fixed & Verified**: Updated `share_document()` in `backend/app/api/routes/shares.py` to mark any existing unrevoked share (`revoked_at IS NULL`) as revoked (`revoked_at = now`, `revoked_by = owner.id`), flush, and insert the new `DocumentShare` row in one transaction. Verified in `test_hard_gates_g1_g2_g3_g4_g5_end_to_end`.
- **Commit**: `ac823e1`

### Entry 4 — 2026-12-06 — Immediate Revocation & Preview Cache Control (G2)
- **Goal**: Ensure revoked users immediately lose preview and download access without browser caching artifacts.
- **AI Mistake / Gap**: Generated `src={`${currentPageUrl}?t=${Date.now()}`}` inline during JSX rendering in `DocumentDetailsPage.tsx`, mutating URLs on every render without providing real cache enforcement.
- **How It Was Fixed & Verified**: Enforced `Cache-Control: no-store, no-cache, must-revalidate, private`, `Pragma: no-cache`, and `Expires: 0` on backend document responses plus live DB share checks on every `/view`, `/pages/{n}`, and `/download` call, alongside a stable React `cacheBust` state refreshed only on manifest load.
- **Commit**: `ac823e1`

### Entry 5 — 2026-12-06 — Single-Origin SPA Fallback vs. Unknown `/api/*` Routes (G1)
- **Goal**: Serve the React SPA and FastAPI API from one Render origin without masking mistyped API calls.
- **AI Mistake / Gap**: Catch-all `/{full_path:path}` served `index.html` (`200 text/html`) for unknown `/api/*` paths instead of JSON `404`.
- **How It Was Fixed & Verified**: Updated `serve_spa()` in `backend/app/main.py` to return HTTP `404` whenever `full_path` is `"api"` or starts with `"api/"`. Verified with `test_single_origin_spa_serving_and_api_404`.
- **Commit**: `ac823e1`

### Entry 6 — 2026-12-06 — Built Frontend Masking Disabled `/docs` in Production
- **Goal**: Keep `/docs`, `/redoc`, and `/openapi.json` completely disabled when `ENVIRONMENT=production`.
- **AI Mistake / Gap**: Once `frontend/dist/index.html` existed, the SPA fallback caught `/docs`, `/redoc`, and `/openapi.json` and returned `200 OK` HTML instead of `404`.
- **How It Was Fixed & Verified**: Explicitly returned HTTP `404` in `serve_spa()` for `docs`, `docs/oauth2-redirect`, `redoc`, and `openapi.json` in production. Verified with `test_health_and_production_docs_disabled`.
- **Commit**: `ac823e1`

### Entry 7 — 2026-12-07 — Forgot/Reset Password Flow & Gmail `STARTTLS` Handshake
- **Goal**: Build an expiring single-use Forgot/Reset Password flow that clears lockouts and revokes all active sessions.
- **AI Mistake / Gap**: Called `smtplib.SMTP.starttls()` without `ssl.create_default_context()`, causing `smtp.gmail.com:587` to drop the handshake (`SMTPServerDisconnected`), and `test_forgot_password_requires_smtp_config` leaked local `.env` SMTP settings.
- **How It Was Fixed & Verified**: Added explicit TLS contexts in `backend/app/services/email.py`, isolated `test_settings`, verified Gmail `STARTTLS` `(235, b'2.7.0 Accepted')`, and passed reset token expiry/single-use tests.
- **Commit**: `ac823e1`

### Entry 8 — 2026-12-07 — Restricting `GET /api/audit/verify` to Admins & Fixing Lock Deadlock (G5)
- **Goal**: Restrict global audit chain verification (`GET /api/audit/verify`) to admins and prevent full-table memory exhaustion.
- **AI Mistake / Gap**: Combined normal-user registration (`app_conn`) and admin creation (`owner_conn`) in one pytest function, deadlocking both connections on advisory lock `AUDIT_CHAIN_LOCK_KEY` (`7_300_001`).
- **How It Was Fixed & Verified**: Restricted `/api/audit/verify` to `require_admin`, streamed rows via `yield_per(500)`, gated frontend verification calls to `user?.role === "admin"`, and split tests into `test_audit_verify_denies_unauthenticated_and_normal_users` and `test_audit_verify_allows_authorized_admin`.
- **Commit**: `ac823e1`

### Entry 9 — 2026-12-07 — Coordinated Security Hardening & Isolated Test Database (G1–G5)
- **Goal**: Remediate audit findings: subprocess preview isolation, page-view & admin CLI auditing, admin indirect share blocking, `FOR SHARE` revocation locking, rate limiting, `X-Forwarded-For` proxy validation, CSP/HSTS, isolated test DB, and external audit checkpoints.
- **AI Mistakes / Gaps**:
  1. Broad refactor in `shares.py` temporarily blocked admins from share moderation (`list_document_shares`, `_perform_revoke`) instead of blocking only `POST /shares` (granting new shares).
  2. Calling `db.expire_all()` after DB tampering in the checkpoint test reloaded the forged hash before building the tampered-checkpoint assertion.
  3. POSIX `RLIMIT_CPU`/`RLIMIT_AS` limits in `render_worker.py` only enforce on Linux/Docker, while process timeout, stripped env, and pixel bounds work cross-platform.
- **How It Was Fixed & Verified**: Restored `allow_admin_management=True` on share listing/revocation while keeping `share_document` owner-only, configured `test_db.sql` + `conftest.py` isolation guards, and passed `95/95` pytest tests + `scripts/verify_audit.py --require-checkpoints` (`138` entries) + concurrent `FOR SHARE` vs `revoke` testing.
- **Commit**: `ac823e1`

### Entry 10 — 2026-12-09 — UI Redesign Scope Correction & Midnight Obsidian Theme
- **Goal**: Apply a modern dark security theme without altering TrustVault's baseline controls, forms, or workflows.
- **AI Mistake / Gap**: Initial redesign added unrequested dashboard cards, search bars, modals, and toast banners outside the `ac823e1` scope.
- **How It Was Fixed & Verified**: Audited side-by-side against `ac823e1`, removed `12` unused wrapper components, restored original controls, and applied the Midnight Obsidian & Emerald CSS theme. Verified with `tsc --noEmit` and `vite build`.
- **Commit**: `3688bfc`

### Entry 11 — 2026-12-09 — Dashboard Shortcut Cleanup, Login Eye Toggle & Strong Password Policy
- **Goal**: Remove the Dashboard top-right upload shortcut, add a password visibility toggle on Login, and enforce strong passwords (`>= 8` chars, upper, lower, digit, special char) on both UI and API.
- **How It Was Built & Verified**: Enforced `_validate_password_strength` in `backend/app/schemas/auth.py` (register, reset, change password), added shared `PasswordStrengthChecklist.tsx` + `passwordStrength.ts`, added `test_weak_passwords_rejected_on_register_reset_and_change`, and passed `101/101` pytest tests + frontend `typecheck` & `build`.
- **Commit**: `3116531`

### Entry 12 — 2026-12-09 — Multi-Format Upload Validation, Drag-and-Drop & Audit Filtering (G5)
- **Goal**: Support 18 document formats (`.pdf`, `.doc`, `.docx`, `.odt`, `.rtf`, `.txt`, `.md`, `.xls`, `.xlsx`, `.csv`, `.ods`, `.ppt`, `.pptx`, `.odp`, `.jpg`, `.jpeg`, `.png`, `.webp`), add multi-file drag-and-drop, show file-type icons, and add audit filtering/pagination by filename, user, action, outcome, and date range.
- **AI Mistake / Gap**: Expanded the frontend accepted extensions first while backend signature detection still rejected `.docx` (`"Unsupported or unrecognized file signature. Allowed types: application/pdf, image/png, image/jpeg"`), and PostgreSQL `CHECK` constraint (`ck_documents_content_type`) needed migration `0004_expand_document_content_types.py`. Also initially did not emphasize clearly enough that no malware scanner is integrated.
- **How It Was Fixed & Verified**: Added real container/signature validation in `backend/app/services/documents.py` (OOXML `word/`/`xl/`/`ppt/`, ODF mimetype/XML checks, OLE2 legacy Office stream inspection, RTF syntax check, UTF-8 text check blocking executable binary prefixes, and Pillow image format matching), created migration `0004`, updated `audit.py` filtering/pagination, verified genuine sample uploads and spoofed ZIP/executable rejections (`107` backend tests passing), and explicitly noted no malware scanner exists.
- **Commit**: `17ec45f`

### Entry 13 — 2026-12-09 — Backblaze B2 S3-Compatible Storage Support
- **Goal**: Ensure `R2StorageBackend` in `backend/app/services/storage.py` works cleanly with free-tier Backblaze B2 S3-compatible buckets as well as Cloudflare R2.
- **How It Was Built & Verified**: Made `R2_REGION` `sync: false` in `render.yaml`, added `request_checksum_calculation="when_required"` and `response_checksum_validation="when_required"` to `BotoConfig` alongside Signature v4 and path-style addressing, and expanded `backend/tests/test_storage.py` to `13` mocked storage tests (`107/107` total backend tests passing; live B2 upload not run locally).
- **Commit**: `8dc9e16`

### Entry 14 — 2026-12-09 — Cloud Password-Reset Email Delivery (SMTP → Resend → Brevo HTTPS API)
- **Goal**: Make Forgot Password work reliably on Render's Free Tier, where outbound SMTP ports (`25`, `465`, `587`) are blocked (`EmailDeliveryError`).
- **AI Mistakes / Gaps**:
  1. Initial production deployment kept SMTP, failing on Render Free due to blocked outbound SMTP ports.
  2. First HTTPS switch used Resend (`fe4c49b`), which failed on Render (`403 validation_error`) because Resend's testing domain `onboarding@resend.dev` only delivers to the Resend account owner's own address without custom domain verification.
- **How It Was Fixed & Verified**: Replaced Resend with Brevo's HTTPS Transactional Email API (`POST https://api.brevo.com/v3/smtp/email` via `httpx`, authenticated via `api-key` header) while preserving `EMAIL_PROVIDER=smtp` for local dev (`backend/app/services/email.py`, `tests/test_email.py`, `test_forgot_password_uses_brevo_https_api_when_configured`).
- **Commits**: `fe4c49b`, `77e61a0`

### Entry 15 — 2026-12-10 — Collapsible Sidebar, Toast Notifications, Login Redesign & Light/Dark Mode
- **Goal**: Add a single sidebar collapse toggle, top-right 2-second success toasts (Login, Password Reset, Upload), two-column Login layout, Upload button/Share label clarity (`"Upload"`, `"View Only"`), and a persistent Dark/Light theme toggle.
- **AI Mistakes / Gaps**:
  1. Refactoring `LoginPage.tsx` temporarily broke local login (`"Invalid username and password"`) because form state handling/submission wiring diverged from the working login flow.
  2. First sidebar collapse implementation hid the entire sidebar rather than collapsing into an icon-only vertical rail with tooltips.
- **How It Was Fixed & Verified**: Restored clean credential capture/submission in `LoginPage.tsx`, refactored `Layout.tsx` + `styles.css` into a narrow collapsed icon rail (`tv_sidebar_collapsed`) with tooltips, added CSS-variable Light/Dark theming (`tv_theme` defaulting to Dark Mode), and verified with `npm run typecheck` and `npm run build`.
- **Commit**: `b947382`

### Entry 16 — 2026-12-10 — Polished Light Mode, 15-Minute Inactivity Timeout & Account Security UX
- **Goal**: Refine Light Mode colors (`#F1F5FB` background, `#E8F0FC` soft-blue sidebar, `#2563EB` primary buttons, `#0F172A` navy text), enforce a **15-minute inactivity timeout** on both backend and multi-tab frontend, and simplify technical labels on **Account Security**.
- **How It Was Built & Verified**:
  - Updated `SESSION_IDLE_TIMEOUT_MINUTES` default to `15` (`backend/app/core/config.py`, `.env.example`), added passive session verification (`GET /api/auth/me?touch=false` via `require_auth_optional_touch`), CSRF-protected `POST /api/auth/keepalive`, and `reason` auditing on `POST /api/auth/logout`.
  - Built multi-tab activity/logout sync (`BroadcastChannel` + `localStorage` without storing tokens), 1-minute `InactivityWarningModal.tsx`, tab-resume re-verification, and friendly `parseUserAgent()` device/browser/OS labels (`frontend/src/utils/deviceInfo.ts`, `SecuritySettingsPage.tsx`).
  - Added `test_session_inactivity_15_minute_expiration_passive_check_and_keepalive` and verified **`115/115` pytest tests** on the isolated `trustvault_test` database, plus `npm run typecheck` and `npm run build` (`vite v6.4.6`). *(Client-side modal timing and Light Mode visuals were verified via compilation/build; headless browser UI automation could not attach because Chrome remote debugging was unavailable.)*
- **Commit**: `c9b9539`
