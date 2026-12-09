# AI Prompt & Mistake Log (`PROMPTS.md`)

An honest, chronological record of how AI tools were used to build and harden **TrustVault**, what mistakes or gaps surfaced during testing and security audits, and how each issue was fixed and verified.

---

## Quick Alignment With the Problem Statement

| Problem Statement Requirement | Related Entries |
|---|---|
| **G1 — No Unauthorised Access & Single-Origin Serving** | Entries 5, 6 |
| **G2 — Immediate Revocation & Preview Cache Safety** | Entries 4, 9 |
| **G3 — Permission Enforcement (`VIEW` vs `DOWNLOAD`)** | Entry 3 |
| **G4 — Owner-Only Control & Admin Boundaries** | Entries 3, 9 |
| **G5 — Tamper-Evident Audit Trail & Verification** | Entries 2, 8, 9 |
| **Auth, Strong Passwords & Password Reset** | Entries 7, 9, 11 |
| **File Storage & Cross-Platform Safety** | Entries 1, 9 |
| **UI Consistency & Controls Restoration** | Entries 10, 11 |

---

## Chronological Development & Fix Log

### Entry 1 — 2026-12-06 — Storage Path Validation Across Windows and Linux
- **Goal**: Validate `ORIGINALS_DIR`, `PREVIEWS_DIR`, and `AUDIT_CHECKPOINT_PATH` in `backend/app/core/config.py` so relative or traversal paths fail startup while Linux production defaults (`/var/lib/trustvault/...`) still load cleanly.
- **AI Mistake / Gap**: Used `PurePath(value).is_absolute()`. On Windows dev machines, `PurePath` evaluates `/var/lib/trustvault/originals` as a relative `PureWindowsPath` (missing a drive letter), causing three config tests to fail immediately.
- **How It Was Fixed & Verified**: Updated `_paths_must_be_absolute()` in `backend/app/core/config.py` to accept POSIX absolute paths cleanly while blocking `..` traversal segments in both POSIX and Windows formats. Verified via parameterized tests in `backend/tests/test_config.py`.
- **Commit**: `ac823e1`

### Entry 2 — 2026-12-06 — Audit Trail Atomicity & Post-Commit Checkpointing (G5)
- **Goal**: Record one HMAC-SHA256 hash-chained row per security action in `audit_logs` and append an external signed checkpoint line via `backend/app/services/audit.py`.
- **AI Mistake / Gap**: Initially wrote the external checkpoint line right after `db.flush()` inside `record_audit_event()`—before PostgreSQL `db.commit()`. When a request failed or rolled back (including `pytest` savepoint rollbacks), the external file retained phantom checkpoint entries for rolled-back DB rows.
- **How It Was Fixed & Verified**: Split external file writes into `write_audit_checkpoint()`, called strictly **after** `db.commit()` succeeds (and skipped when `environment == "test"`). Verified with `test_audit_tamper_detection_catches_direct_database_modification`.
- **Commit**: `ac823e1`

### Entry 3 — 2026-12-06 — Permission Upgrades & Unique Active Share Constraint (G3, G4)
- **Goal**: Allow a document owner to update a recipient's permission (e.g., `VIEW` to `DOWNLOAD`) via `POST /api/documents/{id}/shares` while preserving full audit/share history.
- **AI Mistake / Gap**: Generated code either attempted an in-place `UPDATE` on `document_shares.permission` (blocked by PostgreSQL column grants for `trustvault_app`) or tried inserting a second active row directly (raising `UniqueViolation` on `uq_document_shares_one_active`).
- **How It Was Fixed & Verified**: Updated `share_document()` in `backend/app/api/routes/shares.py` to find any unrevoked (`revoked_at IS NULL`) share for `(document_id, target_user_id)`, mark it `revoked_at = now` and `revoked_by = owner.id`, flush, and insert the new `DocumentShare` row atomically. Verified in `test_hard_gates_g1_g2_g3_g4_g5_end_to_end`.
- **Commit**: `ac823e1`

### Entry 4 — 2026-12-06 — Immediate Revocation & Preview Cache Control (G2)
- **Goal**: Ensure revoked users lose preview and download access immediately without browser image caching or UI flickering.
- **AI Mistake / Gap**: Used `src={`${currentPageUrl}?t=${Date.now()}`}` directly inside JSX render in `DocumentDetailsPage.tsx`, regenerating URLs on every render, while cache safety cannot rely on client query strings.
- **How It Was Fixed & Verified**: Enforced `Cache-Control: no-store, no-cache, must-revalidate, private`, `Pragma: no-cache`, and `Expires: 0` on backend document routes alongside live DB share checks on every `/view`, `/pages/{n}`, and `/download` request. Switched the React viewer to a stable `cacheBust` state refreshed when `load()` fetches a manifest.
- **Commit**: `ac823e1`

### Entry 5 — 2026-12-06 — Single-Origin SPA Fallback vs. Unknown `/api/*` Routes (G1)
- **Goal**: Serve the React SPA (`/` and client routes) and FastAPI API (`/api/*`) from one Render web service while keeping API error responses accurate.
- **AI Mistake / Gap**: Added a catch-all `/{full_path:path}` route returning `index.html`, which silently returned `200 text/html` for mistyped `/api/*` paths instead of JSON `404`.
- **How It Was Fixed & Verified**: Updated `serve_spa()` in `backend/app/main.py` to return HTTP `404` whenever `full_path` is `"api"` or starts with `"api/"`. Verified with `test_single_origin_spa_serving_and_api_404`.
- **Commit**: `ac823e1`

### Entry 6 — 2026-12-06 — Built Frontend Masking Disabled `/docs` in Production
- **Goal**: Ensure OpenAPI schema and Swagger UI (`/docs`, `/redoc`, `/openapi.json`) stay completely disabled when `ENVIRONMENT=production`.
- **AI Mistake / Gap**: After compiling `frontend/dist/index.html`, the SPA catch-all route intercepted `/docs`, `/redoc`, and `/openapi.json` and served `index.html` (`200`) instead of `404`.
- **How It Was Fixed & Verified**: Explicitly returned HTTP `404` in `serve_spa()` for `docs`, `docs/oauth2-redirect`, `redoc`, and `openapi.json` in production. Verified with `test_health_and_production_docs_disabled`.
- **Commit**: `ac823e1`

### Entry 7 — 2026-12-07 — Forgot/Reset Password Flow & Gmail `STARTTLS` Handshake
- **Goal**: Build an SMTP-backed Forgot Password and Reset Password flow with expiring single-use tokens that clears temporary account lockouts and revokes all prior sessions.
- **AI Mistake / Gap**: Called `smtplib.SMTP.starttls()` without an explicit TLS context, causing `smtp.gmail.com:587` to drop the connection (`SMTPServerDisconnected`, HTTP `502`). Also, `test_forgot_password_requires_smtp_config` initially picked up local `.env` SMTP values instead of isolating `test_settings`.
- **How It Was Fixed & Verified**: Passed `ssl.create_default_context()` to `starttls()` and `SMTP_SSL` in `backend/app/services/email.py`, isolated `smtp_host=None` inside `test_settings`, and verified Gmail `STARTTLS` `(235, b'2.7.0 Accepted')` plus all password reset tests.
- **Commit**: `ac823e1`

### Entry 8 — 2026-12-07 — Restricting `GET /api/audit/verify` to Admins & Fixing Test Lock Deadlock (G5)
- **Goal**: Fix the audit finding where any authenticated normal user could trigger global audit chain verification (`GET /api/audit/verify`) and load the full table into memory.
- **AI Mistake / Gap**: After restricting `/api/audit/verify` to `require_admin` and switching `verify_audit_chain()` to `yield_per(500)` streaming, a combined test ran `_register_user` (`app_conn`) and an admin login (`owner_conn`) inside one test function. Both connections contended on advisory lock `AUDIT_CHAIN_LOCK_KEY` (`7_300_001`) until timeout.
- **How It Was Fixed & Verified**: Split the test into independent fixtures (`test_audit_verify_denies_unauthenticated_and_normal_users` and `test_audit_verify_allows_authorized_admin`), gated frontend calls to `user?.role === "admin"`, and verified tests, `scripts/verify_audit.py`, and frontend build.
- **Commit**: `ac823e1`

### Entry 9 — 2026-12-07 — Coordinated Security Hardening & Isolated Test Database (G1–G5)
- **Goal**: Remediate remaining security audit findings: isolated subprocess preview rendering, page-view & admin CLI auditing, admin indirect share escalation, `FOR SHARE` revocation locking, rate limiting, `X-Forwarded-For` proxy validation, CSP/HSTS, isolated PostgreSQL test DB, and external audit checkpoints.
- **AI Mistakes / Gaps**:
  1. Broad search-and-replace in `backend/app/api/routes/shares.py` accidentally blocked admins from moderation (`list_document_shares` and `_perform_revoke`) instead of blocking only `POST /shares` (`grant`).
  2. In `test_audit_checkpoint_verification_catches_tampered_checkpoint_and_forged_db_row`, calling `expire_all()` after DB tampering caused `e1.entry_hash` to reload the forged hash when building the corrupt-checkpoint assertion.
  3. POSIX `resource` limits (`RLIMIT_CPU`/`RLIMIT_AS`) in `render_worker.py` are unavailable on Windows hosts, so CPU/memory limits apply on POSIX/Docker while process timeout, stripped env, and pixel bounds work cross-platform.
- **How It Was Fixed & Verified**: Restored `allow_admin_management=True` on share listing/revocation while keeping `share_document` owner-only (`False`), captured `orig_entry_hash` before tampering, configured `backend/db_setup/test_db.sql` + `conftest.py` isolation guards, and passed `95/95` pytest tests plus `scripts/verify_audit.py --require-checkpoints` (`138` entries) and a concurrent `FOR SHARE` vs `revoke` test script.
- **Commit**: `ac823e1`

### Entry 10 — 2026-12-09 — UI Redesign Scope Correction & Midnight Obsidian Theme
- **Goal**: Apply a modern dark security theme without changing TrustVault's existing controls, forms, navigation, or workflows.
- **AI Mistake / Gap**: An initial full-frontend redesign introduced extra dashboard cards, search/filter bars, confirmation modals, toast popups, and reworded buttons that were not part of the baseline application (`ac823e1`).
- **How It Was Fixed & Verified**: Performed a side-by-side audit against `ac823e1`, removed the unrequested interactive wrappers (`12` unused components), restored exact original page controls and navigation, and applied the **Midnight Obsidian & Emerald** CSS theme (`#090B0E` / `#12161C` / `#34D399`). Verified via `tsc --noEmit` and `vite build`.
- **Commit**: `3688bfc`

### Entry 11 — 2026-12-09 — Dashboard Shortcut Cleanup, Login Eye Toggle & Strong Password Policy
- **Goal**: Apply three targeted enhancements aligned with production password hygiene:
  1. Remove the top-right `"Upload Document"` shortcut from `DashboardPage.tsx` (preserving sidebar upload).
  2. Add an eye/eye-off visibility toggle inside `LoginPage.tsx`'s password field.
  3. Enforce strong passwords (minimum 8 chars, uppercase, lowercase, number, special character) on both frontend (live strength indicator + checklist) and backend.
- **How It Was Built & Verified**: Updated shared `_validate_password_strength` in `backend/app/schemas/auth.py` (enforced across registration, password reset, and password change), created shared `frontend/src/utils/passwordStrength.ts` + `PasswordStrengthChecklist.tsx` used on `RegisterPage`, `ResetPasswordPage`, and `SecuritySettingsPage`, and added `test_weak_passwords_rejected_on_register_reset_and_change`. Verified with `npm run typecheck`, `npm run build`, and `101/101` passing `pytest` tests on the isolated `trustvault_test` database.
- **Commit**: `3116531`
