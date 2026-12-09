# TrustVault Threat Model (`THREATS.md`)

A plain-language security analysis of **TrustVault** mapped directly to the problem statement (**G1–G5 Hard Gates** and core security requirements), detailing each threat, the implemented defenses, automated test proof, and explicit trust boundaries.

---

## 1. Threat Overview (Problem Statement Alignment)

| ID | Gate / Area | Threat Summary | Primary Defense |
|---|---|---|---|
| **T1** | **G1 — No Unauthorised Access** | Direct ID / URL guessing (IDOR) for private files | Backend `authorize_document_access()` on every endpoint |
| **T2** | **G2 — Immediate Revocation** | Access via cached pages, old URLs, or revoke races | `no-store` headers, live DB checks & `FOR SHARE` row locking |
| **T3** | **G3 — Permission Enforcement** | `VIEW`-only user downloading original files | Route-level `require_download=True` + watermarked PNG previews |
| **T4** | **G4 — Owner-Only Control** | Non-owner/admin sharing or tampering with docs | Owner-only `PATCH`/grant; scoped admin moderation |
| **T5** | **G4 — Role Escalation** | User promoting themselves to `admin` via API/SQL | Mass-assignment exclusion + PostgreSQL column grants |
| **T6** | **G5 — Tamper-Evident Audit** | Editing, deleting, or truncating `audit_logs` | Append-only DB grants, immutable triggers, HMAC chain & checkpoints |
| **T7** | **G5 — Audit Erasure** | Deleting documents to wipe access history | Soft-delete (`deleted_at`); `DELETE` revoked from app role |
| **T8** | **File & Renderer Security** | Stored XSS, path traversal, or malformed PDF DoS | Magic-byte checks, hex storage keys, isolated subprocess worker |
| **T9** | **Auth, Sessions & Passwords** | Weak passwords, brute force, CSRF, reset enumeration | Strong complexity policy, Argon2id, HttpOnly+CSRF, rate limits |

---

## 2. Detailed Threats & Verified Defenses

### G1 — No Unauthorised Access

#### T1: Direct Document Access / IDOR (`GET /api/documents/{id}`, `/view`, `/pages/{n}`, `/download`)
- **Attack**: An authenticated user swaps a document UUID in API calls or visits preview/download endpoints directly without owning the document or holding an active share.
- **Defense**:
  - Documents are private by default (`is_owner` or an active, unrevoked, unexpired `DocumentShare` row in PostgreSQL is required).
  - Every metadata, manifest, preview-page, and download endpoint calls `authorize_document_access()` (`backend/app/api/routes/documents.py`). Unauthorized calls return `403 Forbidden` and write `DOCUMENT_ACCESS_DENIED` to `audit_logs`.
- **Proof**: `test_hard_gates_g1_g2_g3_g4_g5_end_to_end`

---

### G2 — Immediate Revocation

#### T2: Stale Access, Browser Caching & Share/Revoke Race Conditions
- **Attack**: After access is revoked, a recipient replays old preview/download URLs, reads cached browser responses, or races an active revoke transaction while starting a preview/download.
- **Defense**:
  - Originals and rendered previews are never exposed in public static directories or presigned URLs.
  - All document, share, and audit responses set strict `NO_STORE_HEADERS` (`Cache-Control: no-store, no-cache, must-revalidate, private`, `Pragma: no-cache`, `Expires: 0`).
  - `authorize_document_access(..., lock_share=True)` acquires a PostgreSQL `SELECT ... FOR SHARE` lock on the active share row during `/view`, `/pages/{n}`, and `/download` before streaming chunks (`StreamingResponse`) and committing the audit record.
- **Proof**: `test_hard_gates_g1_g2_g3_g4_g5_end_to_end`, `test_logout_revokes_session_and_expired_share_denies_access`, and isolated multi-connection `FOR SHARE` vs `revoke` concurrency verification.

---

### G3 — Permission Enforcement

#### T3: `VIEW`-Only User Escalating to Original File Download
- **Attack**: A user granted `VIEW` access bypasses the UI button restriction and calls `GET /api/documents/{id}/download` directly.
- **Defense**:
  - `/download` passes `require_download=True` to `authorize_document_access()`. Any `VIEW`-only share is blocked with `403 Forbidden` and logged as `DOCUMENT_DOWNLOAD_DENIED`.
  - Viewers receive server-rendered PNG page images stamped with a diagonal per-viewer watermark (`TrustVault • viewer_email`), and each `/pages/{n}` request logs `DOCUMENT_PAGE_VIEWED`.
- **Proof**: `test_hard_gates_g1_g2_g3_g4_g5_end_to_end`

---

### G4 — Owner-Only Control & Least-Privilege Roles

#### T4: Unauthorized Metadata Edits, Sharing, Revocation, or Deletion (Including Admin Boundaries)
- **Attack**: Another user (even with `DOWNLOAD` permission) or an administrator tries to read, modify, or share User A's private document.
- **Defense**:
  - Metadata updates (`PATCH /api/documents/{id}`) and granting new shares (`POST /api/documents/{id}/shares`) enforce strict **owner-only** authorization (`allow_admin_management=False`), preventing administrators from granting themselves share access to private files.
  - Authorized administrators (`allow_admin_management=True`) are restricted strictly to moderation actions: listing shares (`GET /shares`), revoking shares (`POST /.../revoke`, `DELETE /.../{share_id}`), and soft-deleting documents (`DELETE /api/documents/{id}`). All other non-owners receive `403`.
- **Proof**: `test_hard_gates_g1_g2_g3_g4_g5_end_to_end`, `test_admin_authorization_blocks_private_read_and_grant_but_allows_moderation`

#### T5: Privilege Escalation / Mass Assignment to `admin` Role
- **Attack**: An attacker sends `"role": "admin"` during registration or attempts SQL updates on `users.role` through the application DB role.
- **Defense**:
  - `RegisterRequest` omits `role`, `User.role` defaults to `'user'`, and PostgreSQL column grants (`0001_initial_schema.py`) exclude `users.role` from `trustvault_app` `INSERT`/`UPDATE` privileges.
  - Only `trustvault_owner` (`scripts/create_admin.py`) can create or promote admins, recording `ADMIN_CREATED` or `USER_PROMOTED` in `audit_logs`.
- **Proof**: `test_registration_enforces_argon2id_and_ignores_role_escalation`, `test_app_role_cannot_create_an_admin`, `test_app_role_cannot_promote_a_user_to_admin`, `test_create_admin_script_writes_audit_entry`

---

### G5 — Tamper-Evident Audit Trail

#### T6: Tampering, Deleting, or Scraping Audit Logs
- **Attack**: Compromised app code or an attacker tries `UPDATE`/`DELETE`/`TRUNCATE` on `audit_logs`, disables triggers, forges sequence order, or abuses `/api/audit/verify` for data exposure / memory exhaustion.
- **Defense**:
  - **Database Privileges**: `trustvault_app` holds only `SELECT` and `INSERT` on `audit_logs`; `trustvault_audit_reader` is strictly read-only.
  - **Database Triggers**: `audit_logs_no_update_delete` and `audit_logs_no_truncate` reject modifications for **every** database role, including `trustvault_owner`.
  - **Cryptographic Chain**: Each row links `prev_hash` -> `entry_hash` using HMAC-SHA256 (`AUDIT_HMAC_KEY`) over sequential gapless `seq` numbers.
  - **Admin-Only Verification**: `GET /api/audit/verify` requires `require_admin` and streams rows in bounded batches (`yield_per(500)`).
  - **External Checkpoints**: Signed lines in `audit_checkpoints.jsonl` (`AUDIT_CHECKPOINT_KEY`) catch DB-level rewrites when checked via `scripts/verify_audit.py --require-checkpoints`.
- **Proof**: `test_app_role_cannot_update_delete_or_truncate_audit_rows`, `test_trigger_blocks_even_the_owner_role`, `test_app_role_cannot_disable_the_trigger`, `test_audit_tamper_detection_catches_direct_database_modification`, `test_audit_verify_denies_unauthenticated_and_normal_users`, `test_audit_verify_allows_authorized_admin`, `test_audit_checkpoint_verification_catches_tampered_checkpoint_and_forged_db_row`

#### T7: Deleting Documents to Erase Evidence
- **Attack**: A user or admin deletes a document to remove audit/sharing history.
- **Defense**: `trustvault_app` has zero `DELETE` privileges on any table (`0001_initial_schema.py`, `0003_password_reset_tokens.py`). Document deletion is implemented as a soft-delete (`documents.deleted_at`), leaving `audit_logs` and `document_shares` intact.
- **Proof**: `test_app_role_cannot_delete_rows`, `test_hard_gates_g1_g2_g3_g4_g5_end_to_end`

---

### File Storage, Renderer Isolation & Authentication Protections

#### T8: Malicious Uploads, Path Traversal & Renderer DoS
- **Attack**: Uploading disguised HTML/scripts as PDF/PNG, decompression bombs, crafted PDFs that hang/exhaust memory, or `../` filename traversal.
- **Defense**:
  - `detect_content_type()` validates raw file magic bytes (`%PDF-`, PNG, JPEG) and enforces size bounds (`MAX_UPLOAD_BYTES`).
  - Original filenames are sanitized (`sanitize_filename()`) and stored strictly under random hex keys (`validate_storage_key()`).
  - Previews render asynchronously inside an isolated single-shot worker subprocess (`app/services/render_worker.py`) with stripped environment secrets (`_sanitized_worker_env()`), `RENDER_TIMEOUT_SECONDS` process kill, image pixel bounds (`PREVIEW_MAX_PAGES`, `PREVIEW_MAX_PIXELS`) without mutating global Pillow settings in the API process, and POSIX `RLIMIT_CPU`/`RLIMIT_AS` limits on Linux/Docker.
- **Proof**: `test_upload_validation_rejects_disguised_scripts_and_oversized_files`, `test_validate_storage_key_rejects_traversal_and_unsafe_names`, `test_renderer_isolation_strips_secrets_rejects_malformed_and_enforces_timeout`

#### T9: Authentication, Password Complexity, Sessions, CSRF & Password Reset Abuse
- **Attack**: Weak passwords, brute-force logins, session fixation, CSRF requests, IP spoofing via `X-Forwarded-For`, account enumeration during forgot-password, or reset link reuse.
- **Defense**:
  - **Strong Password Policy**: Both the frontend live validator (`PasswordStrengthChecklist` + `passwordStrength.ts`) and backend schema validator (`_validate_password_strength` on `RegisterRequest`, `ResetPasswordRequest`, `ChangePasswordRequest`) require >= 8 chars, uppercase, lowercase, number, and special character, rejecting weak passwords with HTTP `422` even when the UI is bypassed.
  - **Hashing & Sessions**: Passwords use Argon2id. Sessions and single-use `password_reset_tokens` store SHA-256 hashes only (`HttpOnly`, `SameSite=Lax`, `Secure` in production), rotate on login/register/password-change, and require `X-CSRF-Token` on unsafe methods.
  - **Brute-Force, Rate Limits & Anti-Enumeration**: 5 failed logins trigger a 15-minute lockout; `SlidingWindowRateLimiter` throttles per-IP bursts (`429`) on `/login`, `/register`, `/forgot-password`, and `/reset-password`; `/forgot-password` returns identical generic responses (`200`), runs SMTP delivery in `BackgroundTasks`, enforces per-email cooldowns, requires `APP_BASE_URL` in production, and clears lockouts/revokes all sessions upon reset. `get_client_ip()` only trusts `X-Forwarded-For` from configured `TRUSTED_PROXY_IPS`, and `main.py` enforces `CSP` + production `HSTS`.
- **Proof**: `test_weak_passwords_rejected_on_register_reset_and_change`, `test_login_session_fixation_rotation_and_csrf_protection`, `test_invalid_login_lockout_and_audit_pseudonymization`, `test_password_change_revokes_other_sessions`, `test_forgot_and_reset_password_unlocks_account_revokes_sessions_and_prevents_reuse`, `test_reset_password_rejects_expired_or_unknown_token`, `test_auth_rate_limiting_and_forgot_password_cooldown`, `test_client_ip_ignores_untrusted_x_forwarded_for`

---

## 3. Explicit Trust Boundaries & Known Limitations

1. **Database Owner + Key Custody (`audit_logs` & External Checkpoints)**:
   - `trustvault_owner` or a PostgreSQL superuser can run `ALTER TABLE audit_logs DISABLE TRIGGER ...`. If an attacker compromises **both** the DB owner/superuser **and** `AUDIT_HMAC_KEY`, database-only `verify_audit_chain()` cannot detect a forged rewrite.
   - `verify_audit_checkpoints()` detects that rewrite using `AUDIT_CHECKPOINT_KEY`, provided `audit_checkpoints.jsonl` and `AUDIT_CHECKPOINT_KEY` are stored outside the database host. `write_audit_checkpoint()` runs best-effort post-commit.
2. **Ephemeral Container Disk**: On platforms such as Render free-tier web services, container-local disk resets across redeploys; durable off-host checkpoint storage requires forwarding checkpoints off-container.
3. **Already-Delivered Downloads & Client Screenshots**:
   - Server-side `FOR SHARE` row locks prevent race conditions before streaming starts, but once file bytes (`DOWNLOAD`) have been delivered to the recipient's browser/disk, they cannot be remotely recalled.
   - `VIEW`-only mode prevents original downloads and embeds per-viewer email watermarks on rendered images, providing attribution rather than client hardware DRM against screen capture.
4. **Windows vs. Linux Renderer Resource Limits**:
   - Subprocess isolation, secret stripping, wall-clock timeout killing (`RENDER_TIMEOUT_SECONDS`), and page/pixel bounds run on both Windows and Linux. POSIX `RLIMIT_CPU` and `RLIMIT_AS` (`RENDER_CPU_SECONDS`, `RENDER_MEMORY_LIMIT_MB`) apply only on Linux/POSIX runtimes (such as Docker).
5. **In-Memory Rate Limiter Scope**: `SlidingWindowRateLimiter` holds window counters in local process memory; multi-instance horizontal scaling would require a shared store such as Redis.
6. **Live Cloud Deployment Not Locally Verified**: Live Cloudflare R2 (`R2StorageBackend` tested with mocked `boto3`), Neon (`roles_neon.sql`), and Render HTTPS/proxy routing (`render.yaml`) have not been executed against live cloud infrastructure during local testing.
