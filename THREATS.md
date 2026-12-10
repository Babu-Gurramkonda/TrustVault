# TrustVault Threat Model (`THREATS.md`)

A plain-language security guide to **TrustVault**, mapped directly to the problem statement (**G1–G5 Hard Gates** and core security controls). Each threat explains the risk, how TrustVault stops it, how we tested it, and where real-world limits remain.

---

## 1. Quick Threat Map

| ID | Requirement Area | What Could Go Wrong (Threat) | How TrustVault Stops It |
|---|---|---|---|
| **T1** | **G1 — No Unauthorised Access** | User guesses another document UUID or URL (IDOR) | Backend checks ownership or active share on every API call |
| **T2** | **G2 — Immediate Revocation** | Revoked user reuses cached pages, old URLs, or races a revoke | `no-store` cache headers, live DB checks & `FOR SHARE` row locking |
| **T3** | **G3 — Permission Enforcement** | `VIEW`-only user calls `/download` directly via API | Route enforces `require_download=True`; previews are watermarked PNGs |
| **T4** | **G4 — Owner-Only Control** | Another user or admin edits, grants shares on, or reads private docs | Owner-only `PATCH`/share grants; admins limited to moderation |
| **T5** | **G4 — Role Escalation** | User sends `"role": "admin"` or runs SQL to promote self | Pydantic excludes `role`; PostgreSQL blocks `trustvault_app` from `users.role` |
| **T6** | **G5 — Tamper-Evident Audit** | Editing, deleting, or truncating `audit_logs` or scraping verify API | Append-only DB grants, immutable triggers, HMAC chain, checkpoints, admin-only verify |
| **T7** | **G5 — Evidence Erasure** | Deleting documents to wipe sharing and access history | Soft-delete (`deleted_at`); `DELETE` revoked from `trustvault_app` |
| **T8** | **Upload & Renderer Safety** | Spoofed executables, ZIP bombs, `../` paths, or malformed PDF DoS | Magic-byte/container checks, random hex keys, isolated subprocess worker |
| **T9** | **Auth, Sessions & Reset** | Weak passwords, brute force, abandoned idle sessions, CSRF, reset abuse | Complexity policy, Argon2id, 15-min idle expiry + `HttpOnly`/CSRF, rate limits, Brevo/SMTP |

---

## 2. Detailed Threats & Verified Controls

### G1 — No Unauthorised Access

#### T1: Direct Document Access / IDOR (`GET /api/documents/{id}`, `/view`, `/pages/{n}`, `/download`)
- **Attack**: A logged-in user swaps a document UUID in API requests or hits preview/download endpoints directly for a file they do not own and were never shared on.
- **Defense**:
  - Every uploaded file is private by default (`is_owner` or an active, unrevoked, unexpired `DocumentShare` row is mandatory).
  - Every metadata, manifest, preview-page, and download endpoint invokes `authorize_document_access()` (`backend/app/api/routes/documents.py`). Unauthorized attempts fail with `403 Forbidden` and write `DOCUMENT_ACCESS_DENIED` to `audit_logs`.
- **Verified By**: `test_hard_gates_g1_g2_g3_g4_g5_end_to_end`

---

### G2 — Immediate Revocation

#### T2: Stale Access, Browser Caching & Share/Revoke Race Conditions
- **Attack**: Immediately after an owner revokes access, the recipient refreshes an old preview/download URL, loads from browser cache, or starts a request at the exact millisecond a revocation commits.
- **Defense**:
  - Files are never placed in public web folders or exposed via public S3/R2/B2 links.
  - All document, share, and audit API responses set strict headers: `Cache-Control: no-store, no-cache, must-revalidate, private`, `Pragma: no-cache`, and `Expires: 0`.
  - During `/view`, `/pages/{n}`, and `/download`, `authorize_document_access(..., lock_share=True)` acquires a PostgreSQL `SELECT ... FOR SHARE` row lock on the active `DocumentShare` row until streaming and audit logging commit, blocking concurrent revocation races.
- **Verified By**: `test_hard_gates_g1_g2_g3_g4_g5_end_to_end`, `test_logout_revokes_session_and_expired_share_denies_access`, and isolated multi-connection `FOR SHARE` vs `revoke` concurrency test.

---

### G3 — Permission Enforcement

#### T3: `VIEW`-Only Recipient Downloading Original Files
- **Attack**: A recipient given `VIEW` access bypasses the UI and calls `GET /api/documents/{id}/download` with `curl` or a script.
- **Defense**:
  - `/download` calls `authorize_document_access(..., require_download=True)`. Any `VIEW` share is denied (`403 Forbidden`) and logged as `DOCUMENT_DOWNLOAD_DENIED`.
  - For previewable formats (`.pdf` and raster images), viewers only receive server-rendered PNG images stamped with a diagonal per-viewer watermark (`TrustVault • viewer_email`), and every page load (`/pages/{n}`) records `DOCUMENT_PAGE_VIEWED`.
- **Verified By**: `test_hard_gates_g1_g2_g3_g4_g5_end_to_end`

---

### G4 — Owner-Only Control & Least-Privilege Roles

#### T4: Unauthorized Sharing, Metadata Edits, Revocation, or Admin Overreach
- **Attack**: A shared recipient (even with `DOWNLOAD` permission) or an administrator tries to read, edit, or share another user's private document.
- **Defense**:
  - Metadata updates (`PATCH /api/documents/{id}`) and granting shares (`POST /api/documents/{id}/shares`) enforce strict **owner-only** access (`allow_admin_management=False`). Even admins cannot grant themselves share access to read private files.
  - Authorized administrators (`allow_admin_management=True`) are scoped exclusively to moderation actions: listing shares (`GET /shares`), revoking shares (`POST /.../revoke`, `DELETE /.../{share_id}`), and soft-deleting documents (`DELETE /api/documents/{id}`).
- **Verified By**: `test_hard_gates_g1_g2_g3_g4_g5_end_to_end`, `test_admin_authorization_blocks_private_read_and_grant_but_allows_moderation`

#### T5: Privilege Escalation to `admin`
- **Attack**: An attacker injects `"role": "admin"` into registration requests or runs SQL to promote their account through compromised app code.
- **Defense**:
  - `RegisterRequest` excludes `role`, `User.role` defaults to `'user'`, and PostgreSQL column privileges (`0001_initial_schema.py`) revoke `trustvault_app` write access to `users.role`.
  - Only `trustvault_owner` (`scripts/create_admin.py`) can create or promote admins, logging `ADMIN_CREATED` or `USER_PROMOTED`.
- **Verified By**: `test_registration_enforces_argon2id_and_ignores_role_escalation`, `test_app_role_cannot_create_an_admin`, `test_app_role_cannot_promote_a_user_to_admin`, `test_create_admin_script_writes_audit_entry`

---

### G5 — Tamper-Evident Audit Trail

#### T6: Modifying, Erasing, or Scraping `audit_logs`
- **Attack**: An attacker tries `UPDATE`/`DELETE`/`TRUNCATE` on `audit_logs`, attempts to disable triggers, alters historical entries, or calls `GET /api/audit/verify` as a regular user to exhaust memory.
- **Defense**:
  - **Role Separation**: `trustvault_app` only has `SELECT` and `INSERT` on `audit_logs`; `trustvault_audit_reader` is read-only.
  - **Immutable Triggers**: `audit_logs_no_update_delete` and `audit_logs_no_truncate` block changes for every PostgreSQL role (including `trustvault_owner`).
  - **HMAC Hash Chain**: Each row computes `entry_hash = HMAC-SHA256(AUDIT_HMAC_KEY, ...)` chained across `prev_hash` and gapless sequence numbers `seq = 1..N`.
  - **Admin-Only Streaming Verify**: `GET /api/audit/verify` requires `require_admin` and streams rows in bounded batches (`yield_per(500)`).
  - **External Checkpoints**: Signed lines in `audit_checkpoints.jsonl` (`AUDIT_CHECKPOINT_KEY`) detect DB rewrites during `scripts/verify_audit.py --require-checkpoints`.
- **Verified By**: `test_app_role_cannot_update_delete_or_truncate_audit_rows`, `test_trigger_blocks_even_the_owner_role`, `test_app_role_cannot_disable_the_trigger`, `test_audit_tamper_detection_catches_direct_database_modification`, `test_audit_verify_denies_unauthenticated_and_normal_users`, `test_audit_verify_allows_authorized_admin`, `test_audit_checkpoint_verification_catches_tampered_checkpoint_and_forged_db_row`

#### T7: Deleting Documents to Erase Audit History
- **Attack**: User or admin deletes a document hoping to wipe audit records or share logs.
- **Defense**: `trustvault_app` has zero `DELETE` grants on any table (`0001_initial_schema.py`, `0003_password_reset_tokens.py`). Document deletion sets `documents.deleted_at` (soft-delete), keeping all share and audit rows intact.
- **Verified By**: `test_app_role_cannot_delete_rows`, `test_hard_gates_g1_g2_g3_g4_g5_end_to_end`

---

### Uploads, Preview Isolation, Authentication & Idle Session Protection

#### T8: Spoofed Files, Path Traversal, Archive Bombs & Renderer DoS
- **Attack**: Uploading an executable renamed to `.docx` or `.pdf`, uploading an arbitrary `.zip` renamed to `.docx`, ZIP decompression bombs, `../` filename traversal, oversized payloads, or malformed PDFs that hang/crash the server.
- **Defense**:
  - **18 Allowed Formats Validated by Content (`documents.py`, `constants.py`)**: Checks PDF headers, ZIP decompression bounds (`_MAX_ZIP_ENTRIES`, uncompressed size caps) and internal Office markers (`word/`, `xl/`, `ppt/`, OpenDocument `mimetype`/XML, rejecting `<!DOCTYPE`/`<!ENTITY`), OLE2 stream directories for `.doc`/`.xls`/`.ppt`, RTF syntax, UTF-8 text checks rejecting executable binary prefixes (`MZ`, `\x7fELF`, etc.), and Pillow image format matching, up to `25 MB` (`MAX_UPLOAD_BYTES`).
  - **Safe Storage Keys**: User filenames are sanitized (`sanitize_filename()`) for display only; actual objects live under server-generated random hex keys (`validate_storage_key()`).
  - **Subprocess Renderer Sandbox (`render_worker.py`)**: PDF/image preview rendering runs asynchronously in an isolated subprocess with secrets stripped (`_sanitized_worker_env()`), `RENDER_TIMEOUT_SECONDS` process termination, pixel/page caps (`PREVIEW_MAX_PAGES`, `PREVIEW_MAX_PIXELS`), and POSIX `RLIMIT_CPU`/`RLIMIT_AS` limits on Linux/Docker.
- **Verified By**: `test_upload_validation_rejects_disguised_scripts_and_oversized_files`, `test_upload_supports_all_allowed_formats_and_blocks_spoofed_or_unsafe_files`, `test_duplicate_filenames_store_independently_without_overwrite`, `test_validate_storage_key_rejects_traversal_and_unsafe_names`, `test_renderer_isolation_strips_secrets_rejects_malformed_and_enforces_timeout`

#### T9: Weak Passwords, Brute Force, Abandoned Idle Sessions, CSRF & Reset Abuse
- **Attack**: Weak passwords, credential stuffing, session fixation, CSRF attacks, spoofed `X-Forwarded-For` headers, leaving an unlocked session open indefinitely on a shared device, or enumerating emails via Forgot Password.
- **Defense**:
  - **Strong Password Policy**: Minimum 8 chars, upper/lowercase, digit, and special character enforced on both frontend and backend (`_validate_password_strength`), rejecting weak passwords (`422`) even on direct API calls.
  - **Argon2id & Cookie/CSRF Isolation**: Sessions and single-use `password_reset_tokens` store SHA-256 hashes only (`HttpOnly`, `SameSite=Lax`, `Secure` in production), rotate on auth/password-change, never use `localStorage` for tokens, and require `X-CSRF-Token` on unsafe methods.
  - **15-Minute Inactivity Timeout (Backend + Multi-Tab)**: Backend rejects idle sessions after `SESSION_IDLE_TIMEOUT_MINUTES=15` (`deps.py`). Passive checks (`GET /api/auth/me?touch=false`) verify expiry without resetting `last_seen_at`, while explicit `Stay Logged In` calls CSRF-protected `POST /api/auth/keepalive`. Frontend warns at 14 minutes, syncs activity/logout across tabs (`BroadcastChannel` + `localStorage`), and records inactivity logouts in `audit_logs`.
  - **Rate Limits, Proxy Trust & Password Reset**: 5 failed logins trigger a 15-minute lockout; `SlidingWindowRateLimiter` throttles `/login`, `/register`, `/forgot-password`, and `/reset-password` (`429`); `/forgot-password` dispatches **Brevo HTTPS API** or **SMTP** emails in `BackgroundTasks` with identical `200` responses, per-email cooldown, required production `APP_BASE_URL`, lockout clearing, and full session revocation on reset. `get_client_ip()` trusts `X-Forwarded-For` only from `TRUSTED_PROXY_IPS`, and `main.py` sets `CSP` + production `HSTS`.
- **Verified By**: `test_weak_passwords_rejected_on_register_reset_and_change`, `test_login_session_fixation_rotation_and_csrf_protection`, `test_session_inactivity_15_minute_expiration_passive_check_and_keepalive`, `test_invalid_login_lockout_and_audit_pseudonymization`, `test_password_change_revokes_other_sessions`, `test_forgot_and_reset_password_unlocks_account_revokes_sessions_and_prevents_reuse`, `test_forgot_password_uses_brevo_https_api_when_configured`, `test_reset_password_rejects_expired_or_unknown_token`, `test_auth_rate_limiting_and_forgot_password_cooldown`, `test_client_ip_ignores_untrusted_x_forwarded_for`

---

## 3. Explicit Trust Boundaries & Honest Limitations

1. **Database Owner & Checkpoint Custody**: `trustvault_owner` or a PostgreSQL superuser can disable triggers (`ALTER TABLE audit_logs DISABLE TRIGGER ...`). Compromising **both** the DB owner/superuser **and** `AUDIT_HMAC_KEY` defeats DB-only verification—which is why `audit_checkpoints.jsonl` + `AUDIT_CHECKPOINT_KEY` should be forwarded off-host.
2. **Ephemeral Container Disk**: On Render Free services, local container disk resets across redeploys; durable checkpoints require shipping `audit_checkpoints.jsonl` off-container.
3. **Already-Delivered Downloads & Client Screenshots**: `FOR SHARE` row locks stop revocation races before download streaming begins, but bytes already written to a recipient's browser/disk cannot be remotely deleted. `VIEW` watermarks deter sharing and identify leaks rather than providing hardware DRM against camera photos or screenshots.
4. **No Antivirus / Malware Scanner Integrated**: Structural and signature checks block disguised executables, ZIP bombs, and XML entity tricks, **not** malicious Office macros or zero-day file payloads.
5. **Windows vs. Linux Renderer Resource Limits**: Subprocess isolation, secret stripping, wall-clock timeouts (`RENDER_TIMEOUT_SECONDS`), and pixel bounds work on both Windows and Linux. OS-level `RLIMIT_CPU` and `RLIMIT_AS` (`RENDER_CPU_SECONDS`, `RENDER_MEMORY_LIMIT_MB`) apply only on Linux/POSIX hosts (such as Docker).
6. **In-Memory Rate Limiter**: `SlidingWindowRateLimiter` tracks windows in local process memory; multi-instance horizontal scaling would require a shared Redis store.
7. **Client Idle Timers vs. Server Authority**: Multi-tab JavaScript timers provide the 1-minute warning modal and synchronized UX redirect, while PostgreSQL `sessions.last_seen_at`, `expires_at`, and `revoked_at` remain the authoritative enforcement boundary.
8. **Local Mocked Cloud Tests**: Automated `pytest` checks verify `R2StorageBackend` (Cloudflare R2 / Backblaze B2) and `BrevoEmailSender` using mocked S3/HTTP clients; live cloud behavior must be validated directly in the deployed Render + Neon + B2/R2 + Brevo environment.
