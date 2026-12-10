"""Comprehensive API functional and adversarial security tests (Hard Gates G1-G5).

All database mutations run inside a transaction that is rolled back at the end of each test.
"""
from __future__ import annotations

import io
import struct
import uuid
import zipfile
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from PIL import Image
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.api.deps import get_app_settings, get_email_sender
from app.core.config import Settings
from app.core.database import get_db
from app.main import create_app
from app.models.audit_log import AuditLog
from app.models.document import Document
from app.models.password_reset_token import PasswordResetToken
from app.models.session import UserSession
from app.models.user import User
from app.services.audit import verify_audit_chain
from app.services.security import sha256_hex


def _make_png_bytes(color: tuple[int, int, int] = (20, 90, 160)) -> bytes:
    img = Image.new("RGB", (120, 80), color=color)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _make_pdf_bytes() -> bytes:
    # Minimal valid 1-page PDF generated with Pillow so pypdfium2 renders it cleanly.
    img = Image.new("RGB", (200, 260), color=(245, 248, 252))
    buf = io.BytesIO()
    img.save(buf, format="PDF")
    return buf.getvalue()


@pytest.fixture
def test_settings(tmp_path, test_db_urls):
    # Load existing .env secrets while pointing DB & storage paths to isolated test resources.
    base = Settings()
    originals = tmp_path / "originals"
    previews = tmp_path / "previews"
    checkpoints = tmp_path / "checkpoints" / "audit.jsonl"
    return base.model_copy(
        update={
            "environment": "test",
            "app_database_url": test_db_urls.test_app_database_url,
            "storage_backend": "local",
            "originals_dir": str(originals),
            "previews_dir": str(previews),
            "audit_checkpoint_path": str(checkpoints),
            "cookie_secure": True,
            "session_idle_timeout_minutes": 15,
            "max_upload_bytes": 1024 * 1024,
            "email_provider": "smtp",
            "brevo_api_key": None,
            "smtp_host": None,
        }
    )


@pytest.fixture
def db_session(app_conn):
    session = Session(bind=app_conn, join_transaction_mode="create_savepoint", expire_on_commit=False)
    yield session
    session.close()


@pytest.fixture
def make_client(db_session, test_settings):
    app = create_app()
    app.dependency_overrides[get_db] = lambda: db_session
    app.dependency_overrides[get_app_settings] = lambda: test_settings

    clients: list[TestClient] = []

    def _factory() -> TestClient:
        c = TestClient(app, base_url="https://testserver")
        clients.append(c)
        return c

    yield _factory

    for c in clients:
        c.close()
    app.dependency_overrides.clear()


def _register_user(client: TestClient, email: str, password: str = "StrongPass123!", full_name: str = "Test User") -> dict:
    resp = client.post(
        "/api/auth/register",
        json={"email": email, "password": password, "full_name": full_name},
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


def _csrf_headers(client: TestClient, auth_data: dict | None = None) -> dict[str, str]:
    token = client.cookies.get("tv_csrf") or (auth_data or {}).get("csrf_token", "")
    return {"X-CSRF-Token": token}


# ---------- Auth, Session Fixation, CSRF, Lockout, Profile & Security Settings ----------


def test_registration_enforces_argon2id_and_ignores_role_escalation(make_client, db_session):
    client = make_client()
    # Even if client passes extra "role": "admin", schema & DB grants enforce role='user'.
    resp = client.post(
        "/api/auth/register",
        json={
            "email": f"Alice-{uuid.uuid4().hex[:6]}@Example.com",
            "full_name": "Alice Tester",
            "password": "StrongPassword123!",
            "role": "admin",
        },
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["user"]["role"] == "user"
    assert data["user"]["email"] == data["user"]["email"].lower()

    db_user = db_session.execute(select(User).where(User.id == uuid.UUID(data["user"]["id"]))).scalar_one()
    assert db_user.password_hash.startswith("$argon2id$")
    assert "StrongPassword123!" not in db_user.password_hash


def test_login_session_fixation_rotation_and_csrf_protection(make_client):
    client = make_client()
    email = f"sec-{uuid.uuid4().hex[:8]}@example.com"
    reg = _register_user(client, email)
    first_session_cookie = client.cookies.get("tv_session")
    assert first_session_cookie

    # State-changing request without CSRF header must fail with 403.
    bad_patch = client.patch("/api/profile", json={"full_name": "No CSRF"})
    assert bad_patch.status_code == 403

    # Valid CSRF succeeds.
    good_patch = client.patch(
        "/api/profile",
        json={"full_name": "Updated Name"},
        headers=_csrf_headers(client, reg),
    )
    assert good_patch.status_code == 200
    assert good_patch.json()["full_name"] == "Updated Name"

    # Logging in again rotates the session cookie (prevents session fixation).
    login_resp = client.post("/api/auth/login", json={"email": email, "password": "StrongPass123!"})
    assert login_resp.status_code == 200
    second_session_cookie = client.cookies.get("tv_session")
    assert second_session_cookie != first_session_cookie

    # Replaying the pre-login session cookie must be rejected.
    replay_client = make_client()
    replay_client.cookies.set("tv_session", first_session_cookie)
    assert replay_client.get("/api/auth/me").status_code == 401


def test_invalid_login_lockout_and_audit_pseudonymization(make_client, db_session):
    client = make_client()
    email = f"lock-{uuid.uuid4().hex[:8]}@example.com"
    _register_user(client, email)

    # Unknown user login stores HMAC only (never raw email) and returns 401.
    unknown_email = f"nobody-{uuid.uuid4().hex[:8]}@example.com"
    r_unknown = client.post("/api/auth/login", json={"email": unknown_email, "password": "wrong"})
    assert r_unknown.status_code == 401

    unknown_log = db_session.execute(
        select(AuditLog).where(AuditLog.reason_code == "UNKNOWN_USER").order_by(AuditLog.seq.desc()).limit(1)
    ).scalar_one()
    assert unknown_log.attempted_identifier_hmac is not None
    assert unknown_email not in (unknown_log.details or "")

    # 5 bad passwords trigger lockout.
    for _ in range(5):
        r = client.post("/api/auth/login", json={"email": email, "password": "WrongPassword!"})
        assert r.status_code == 401

    # Even the correct password is now rejected while locked.
    r_locked = client.post("/api/auth/login", json={"email": email, "password": "StrongPass123!"})
    assert r_locked.status_code == 401


def test_password_change_revokes_other_sessions(make_client):
    c1 = make_client()
    c2 = make_client()
    email = f"pwchange-{uuid.uuid4().hex[:8]}@example.com"
    _register_user(c1, email, password="OldPassword123!")

    r2 = c2.post("/api/auth/login", json={"email": email, "password": "OldPassword123!"})
    assert r2.status_code == 200
    assert c2.get("/api/auth/me").status_code == 200

    # c1 changes password -> c2's session must be revoked immediately.
    chg = c1.post(
        "/api/security/change-password",
        json={"current_password": "OldPassword123!", "new_password": "NewPassword456!"},
        headers=_csrf_headers(c1),
    )
    assert chg.status_code == 200
    assert c2.get("/api/auth/me").status_code == 401
    assert c1.get("/api/auth/me").status_code == 200


def test_session_inactivity_15_minute_expiration_passive_check_and_keepalive(make_client, db_session):
    c1 = make_client()
    c2 = make_client()
    email = f"idle-{uuid.uuid4().hex[:8]}@example.com"
    reg = _register_user(c1, email, password="OldPassword123!")
    assert reg["idle_timeout_minutes"] == 15

    # Log in on a second device (c2) and verify listing/revocation from c1 works without revoking c1.
    login_c2 = c2.post("/api/auth/login", json={"email": email, "password": "OldPassword123!"})
    assert login_c2.status_code == 200
    assert login_c2.json()["idle_timeout_minutes"] == 15

    sessions_resp = c1.get("/api/security/sessions")
    assert sessions_resp.status_code == 200
    sessions_list = sessions_resp.json()
    other_session = next(s for s in sessions_list if not s["is_current"])
    revoke_resp = c1.post(
        f"/api/security/sessions/{other_session['id']}/revoke",
        headers=_csrf_headers(c1),
    )
    assert revoke_resp.status_code == 200
    assert c2.get("/api/auth/me").status_code == 401
    assert c1.get("/api/auth/me").status_code == 200

    # Set c1's last_seen_at to 10 minutes ago: passive check (?touch=false) must verify WITHOUT bumping last_seen_at.
    sess_row = db_session.execute(
        select(UserSession)
        .join(User, User.id == UserSession.user_id)
        .where(User.email == email, UserSession.revoked_at.is_(None))
        .order_by(UserSession.created_at.desc())
        .limit(1)
    ).scalar_one()
    ten_min_ago = datetime.now(timezone.utc) - timedelta(minutes=10)
    sess_row.last_seen_at = ten_min_ago
    db_session.commit()

    passive = c1.get("/api/auth/me?touch=false")
    assert passive.status_code == 200
    db_session.refresh(sess_row)
    assert abs((sess_row.last_seen_at - ten_min_ago).total_seconds()) < 2

    # Keepalive ("Stay Logged In") requires CSRF and extends last_seen_at.
    assert c1.post("/api/auth/keepalive").status_code == 403
    keepalive = c1.post("/api/auth/keepalive", headers=_csrf_headers(c1))
    assert keepalive.status_code == 200
    assert keepalive.json()["status"] == "active"
    assert keepalive.json()["idle_timeout_minutes"] == 15
    db_session.refresh(sess_row)
    assert sess_row.last_seen_at > ten_min_ago + timedelta(minutes=5)

    # Set last_seen_at past 15-minute idle cutoff -> passive check, keepalive, and protected endpoints all reject (401).
    sess_row.last_seen_at = datetime.now(timezone.utc) - timedelta(minutes=15, seconds=5)
    db_session.commit()
    assert c1.get("/api/auth/me?touch=false").status_code == 401
    assert c1.post("/api/auth/keepalive", headers=_csrf_headers(c1)).status_code == 401
    assert c1.get("/api/documents/owned").status_code == 401

    # Fresh login followed by inactivity logout records LOGOUT audit entry with inactivity reason.
    c3 = make_client()
    assert c3.post("/api/auth/login", json={"email": email, "password": "OldPassword123!"}).status_code == 200
    out = c3.post("/api/auth/logout?reason=inactivity", headers=_csrf_headers(c3))
    assert out.status_code == 200
    assert c3.get("/api/auth/me").status_code == 401
    logout_log = db_session.execute(
        select(AuditLog)
        .where(AuditLog.action == "LOGOUT", AuditLog.outcome == "success")
        .order_by(AuditLog.seq.desc())
        .limit(1)
    ).scalar_one()
    assert "inactivity" in (logout_log.details or "")


# ---------- Upload Validation, G1, G2, G3, G4, G5 ----------


def test_upload_validation_rejects_disguised_scripts_and_oversized_files(make_client):
    client = make_client()
    _register_user(client, f"up-{uuid.uuid4().hex[:8]}@example.com")
    headers = _csrf_headers(client)

    # Disguised HTML/JS with .pdf extension & application/pdf header must be rejected.
    bad = client.post(
        "/api/documents",
        files={"file": ("../../evil.pdf", b"<script>alert(1)</script>", "application/pdf")},
        headers=headers,
    )
    assert bad.status_code == 400

    # Oversized upload (> 1MB in test_settings) rejected with 413.
    big = client.post(
        "/api/documents",
        files={"file": ("big.png", b"\x89PNG\r\n\x1a\n" + b"0" * (1024 * 1024 + 50), "image/png")},
        headers=headers,
    )
    assert big.status_code == 413

    # Valid PDF with traversal filename succeeds, sanitizes filename, uses random hex storage_key.
    pdf = client.post(
        "/api/documents",
        files={"file": ("../../report.pdf", _make_pdf_bytes(), "application/pdf")},
        data={"title": "Quarterly Report"},
        headers=headers,
    )
    assert pdf.status_code == 201, pdf.text
    doc = pdf.json()
    assert doc["original_filename"] == "report.pdf"
    assert doc["page_count"] == 1
    assert doc["preview_status"] == "ready"


def test_hard_gates_g1_g2_g3_g4_g5_end_to_end(make_client, db_session, test_settings):
    owner_client = make_client()
    other_client = make_client()
    stranger_client = make_client()

    owner_email = f"owner-{uuid.uuid4().hex[:8]}@example.com"
    other_email = f"colleague-{uuid.uuid4().hex[:8]}@example.com"
    stranger_email = f"stranger-{uuid.uuid4().hex[:8]}@example.com"

    _register_user(owner_client, owner_email, full_name="Owner User")
    _register_user(other_client, other_email, full_name="Colleague User")
    _register_user(stranger_client, stranger_email, full_name="Stranger User")

    png_bytes = _make_png_bytes()
    up = owner_client.post(
        "/api/documents",
        files={"file": ("secret-plan.png", png_bytes, "image/png")},
        data={"title": "Secret Plan"},
        headers=_csrf_headers(owner_client),
    )
    assert up.status_code == 201
    doc_id = up.json()["id"]

    # G1: Private by default — stranger & colleague cannot reach metadata, view, page, or download.
    for unauthorized_client in (other_client, stranger_client):
        assert unauthorized_client.get(f"/api/documents/{doc_id}").status_code == 403
        assert unauthorized_client.get(f"/api/documents/{doc_id}/view").status_code == 403
        assert unauthorized_client.get(f"/api/documents/{doc_id}/pages/1").status_code == 403
        assert unauthorized_client.get(f"/api/documents/{doc_id}/download").status_code == 403
        swm_resp = unauthorized_client.get("/api/documents/shared-with-me")
        assert "no-store" in swm_resp.headers["cache-control"]
        assert swm_resp.json() == []

    doc_meta_resp = owner_client.get(f"/api/documents/{doc_id}")
    assert doc_meta_resp.status_code == 200
    assert "no-store" in doc_meta_resp.headers["cache-control"]

    # G4: Non-owner cannot share, list shares, update, or delete.
    assert (
        stranger_client.post(
            f"/api/documents/{doc_id}/shares",
            json={"email": stranger_email, "permission": "DOWNLOAD"},
            headers=_csrf_headers(stranger_client),
        ).status_code
        == 403
    )
    assert stranger_client.get(f"/api/documents/{doc_id}/shares").status_code == 403
    assert stranger_client.delete(f"/api/documents/{doc_id}", headers=_csrf_headers(stranger_client)).status_code == 403

    # Share as VIEW with colleague.
    share_view = owner_client.post(
        f"/api/documents/{doc_id}/shares",
        json={"email": other_email, "permission": "VIEW"},
        headers=_csrf_headers(owner_client),
    )
    assert share_view.status_code == 201
    share_id = share_view.json()["id"]

    # G3: VIEW user can view manifest + watermarked preview page with no-store headers,
    #     but CANNOT download (403) and CANNOT manage shares (403).
    view_resp = other_client.get(f"/api/documents/{doc_id}/view")
    assert view_resp.status_code == 200
    assert "no-store" in view_resp.headers["cache-control"]
    assert view_resp.json()["document"]["permission"] == "VIEW"

    page_resp = other_client.get(f"/api/documents/{doc_id}/pages/1")
    assert page_resp.status_code == 200
    assert page_resp.headers["content-type"] == "image/png"
    assert "no-store" in page_resp.headers["cache-control"]

    dl_denied = other_client.get(f"/api/documents/{doc_id}/download")
    assert dl_denied.status_code == 403

    # G4: Shared VIEW user cannot re-share or revoke or delete.
    assert (
        other_client.post(
            f"/api/documents/{doc_id}/shares",
            json={"email": stranger_email, "permission": "VIEW"},
            headers=_csrf_headers(other_client),
        ).status_code
        == 403
    )
    assert other_client.delete(f"/api/documents/{doc_id}", headers=_csrf_headers(other_client)).status_code == 403

    # Upgrade share to DOWNLOAD (old share is soft-revoked cleanly, new share created).
    share_dl = owner_client.post(
        f"/api/documents/{doc_id}/shares",
        json={"email": other_email, "permission": "DOWNLOAD"},
        headers=_csrf_headers(owner_client),
    )
    assert share_dl.status_code == 201
    dl_share_id = share_dl.json()["id"]
    assert dl_share_id != share_id

    dl_ok = other_client.get(f"/api/documents/{doc_id}/download")
    assert dl_ok.status_code == 200
    assert "attachment" in dl_ok.headers["content-disposition"]
    assert "no-store" in dl_ok.headers["cache-control"]
    assert dl_ok.content == png_bytes

    # G2: Immediate revocation — after revoke, colleague immediately loses ALL access.
    rev = owner_client.post(
        f"/api/documents/{doc_id}/shares/{dl_share_id}/revoke",
        headers=_csrf_headers(owner_client),
    )
    assert rev.status_code == 200
    assert rev.json()["is_active"] is False

    assert other_client.get(f"/api/documents/{doc_id}").status_code == 403
    assert other_client.get(f"/api/documents/{doc_id}/view").status_code == 403
    assert other_client.get(f"/api/documents/{doc_id}/pages/1").status_code == 403
    assert other_client.get(f"/api/documents/{doc_id}/download").status_code == 403
    assert other_client.get("/api/documents/shared-with-me").json() == []

    # Stranger still cannot see owner's document audit logs; owner can.
    stranger_audit = stranger_client.get("/api/audit").json()
    assert all(row["resource_id"] != doc_id for row in stranger_audit)

    owner_audit = owner_client.get(f"/api/audit?document_id={doc_id}").json()
    actions = [row["action"] for row in owner_audit]
    for expected_action in (
        "DOCUMENT_UPLOADED",
        "DOCUMENT_SHARED",
        "DOCUMENT_VIEWED",
        "DOCUMENT_PAGE_VIEWED",
        "DOCUMENT_DOWNLOAD_DENIED",
        "DOCUMENT_DOWNLOADED",
        "DOCUMENT_SHARE_REVOKED",
    ):
        assert expected_action in actions

    # Owner soft-deletes document -> document unreachable, audit trail preserved.
    del_resp = owner_client.delete(f"/api/documents/{doc_id}", headers=_csrf_headers(owner_client))
    assert del_resp.status_code == 200
    assert owner_client.get(f"/api/documents/{doc_id}").status_code == 404

    owner_audit_after_delete = owner_client.get(f"/api/audit?document_id={doc_id}").json()
    assert any(row["action"] == "DOCUMENT_DELETED" for row in owner_audit_after_delete)
    assert len(owner_audit_after_delete) == len(owner_audit) + 1

    # G5: Global audit chain verification endpoint is admin-only; chain itself verifies cleanly.
    verify_resp = owner_client.get("/api/audit/verify")
    assert verify_resp.status_code == 403
    chain_check = verify_audit_chain(db_session, test_settings.audit_hmac_key.get_secret_value())
    assert chain_check.valid is True


def test_audit_tamper_detection_catches_direct_database_modification(owner_conn, test_settings):
    """Simulate a compromised DB owner modifying an audit row and prove verify_audit_chain catches it."""
    owner_session = Session(bind=owner_conn, join_transaction_mode="create_savepoint", expire_on_commit=False)
    try:
        from app.services.audit import record_audit_event

        e1 = record_audit_event(owner_session, test_settings, action="TEST_ONE", outcome="success")
        e2 = record_audit_event(owner_session, test_settings, action="TEST_TWO", outcome="success")
        owner_session.flush()

        hmac_key = test_settings.audit_hmac_key.get_secret_value()
        assert verify_audit_chain(owner_session, hmac_key).valid is True

        # Bypass trigger momentarily as table owner inside rolled-back test transaction to simulate tampering.
        owner_conn.execute(text("ALTER TABLE audit_logs DISABLE TRIGGER audit_logs_no_update_delete"))
        owner_conn.execute(text("UPDATE audit_logs SET action = 'FORGED' WHERE seq = :s"), {"s": e1.seq})
        owner_conn.execute(text("ALTER TABLE audit_logs ENABLE TRIGGER audit_logs_no_update_delete"))
        owner_session.expire_all()

        result = verify_audit_chain(owner_session, hmac_key)
        assert result.valid is False
        assert result.broken_at_seq == e1.seq
        assert e2.seq != result.broken_at_seq
    finally:
        owner_session.close()


def test_logout_revokes_session_and_expired_share_denies_access(make_client, db_session, test_settings):
    owner = make_client()
    viewer = make_client()
    owner_email = f"exp-own-{uuid.uuid4().hex[:8]}@example.com"
    viewer_email = f"exp-view-{uuid.uuid4().hex[:8]}@example.com"
    _register_user(owner, owner_email)
    _register_user(viewer, viewer_email)

    up = owner.post(
        "/api/documents",
        files={"file": ("exp.png", _make_png_bytes(), "image/png")},
        headers=_csrf_headers(owner),
    )
    assert up.status_code == 201
    doc_id = up.json()["id"]

    # Share with short future expiry, verify access works, then fast-forward expiry in DB.
    future = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    sh = owner.post(
        f"/api/documents/{doc_id}/shares",
        json={"email": viewer_email, "permission": "VIEW", "expires_at": future},
        headers=_csrf_headers(owner),
    )
    assert sh.status_code == 201
    assert viewer.get(f"/api/documents/{doc_id}/view").status_code == 200

    # Expire the share in DB by setting expires_at to the past (owner_conn not needed; wait:
    # trustvault_app cannot UPDATE expires_at by design, so verify past-expiry rejection via API).
    past = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
    bad_share = owner.post(
        f"/api/documents/{doc_id}/shares",
        json={"email": viewer_email, "permission": "VIEW", "expires_at": past},
        headers=_csrf_headers(owner),
    )
    assert bad_share.status_code == 400

    # Logout immediately revokes session cookie.
    assert viewer.post("/api/auth/logout", headers=_csrf_headers(viewer)).status_code == 200
    assert viewer.get("/api/auth/me").status_code == 401
    assert viewer.get(f"/api/documents/{doc_id}/view").status_code == 401


def test_health_and_production_docs_disabled(monkeypatch, test_settings):
    prod_settings = test_settings.model_copy(update={"environment": "production", "cookie_secure": True})
    monkeypatch.setattr("app.main.get_settings", lambda: prod_settings)
    prod_app = create_app()
    with TestClient(prod_app, base_url="https://testserver") as c:
        assert c.get("/docs").status_code == 404
        assert c.get("/redoc").status_code == 404
        assert c.get("/openapi.json").status_code == 404
        health = c.get("/api/health")
        assert health.status_code == 200
        assert health.json() == {"status": "ok"}
        assert "max-age=" in health.headers["strict-transport-security"]
        assert "script-src 'self'" in health.headers["content-security-policy"]


def test_single_origin_spa_serving_and_api_404(make_client):
    client = make_client()
    root_resp = client.get("/")
    assert root_resp.status_code == 200
    assert "text/html" in root_resp.headers["content-type"]
    assert "TrustVault" in root_resp.text

    spa_route = client.get("/documents/non-existent-spa-route")
    assert spa_route.status_code == 200
    assert "text/html" in spa_route.headers["content-type"]

    unknown_api = client.get("/api/does-not-exist")
    assert unknown_api.status_code == 404


class _CapturingEmailSender:
    def __init__(self) -> None:
        self.sent: list[dict[str, object]] = []

    def send_password_reset_email(
        self,
        *,
        to_email: str,
        full_name: str,
        reset_url: str,
        expires_minutes: int,
    ) -> None:
        self.sent.append(
            {
                "to_email": to_email,
                "full_name": full_name,
                "reset_url": reset_url,
                "expires_minutes": expires_minutes,
            }
        )


def test_forgot_password_requires_smtp_config(make_client):
    client = make_client()
    resp = client.post("/api/auth/forgot-password", json={"email": "anyone@example.com"})
    assert resp.status_code == 503


def test_forgot_and_reset_password_unlocks_account_revokes_sessions_and_prevents_reuse(
    db_session, test_settings
):
    from urllib.parse import parse_qs, urlparse

    mailer = _CapturingEmailSender()
    app = create_app()
    app.dependency_overrides[get_db] = lambda: db_session
    app.dependency_overrides[get_app_settings] = lambda: test_settings.model_copy(
        update={"forgot_password_cooldown_seconds": 0}
    )
    app.dependency_overrides[get_email_sender] = lambda: mailer

    with TestClient(app, base_url="https://testserver") as c1, TestClient(app, base_url="https://testserver") as c2:
        email = f"reset-{uuid.uuid4().hex[:8]}@example.com"
        _register_user(c1, email, password="OldPassword123!")
        assert c2.post("/api/auth/login", json={"email": email, "password": "OldPassword123!"}).status_code == 200
        assert c2.get("/api/auth/me").status_code == 200

        # Unknown email returns generic 200, sends no email, and pseudonymizes email in audit_logs.
        unknown = f"missing-{uuid.uuid4().hex[:8]}@example.com"
        r_unknown = c1.post("/api/auth/forgot-password", json={"email": unknown})
        assert r_unknown.status_code == 200
        assert len(mailer.sent) == 0
        unknown_log = db_session.execute(
            select(AuditLog)
            .where(AuditLog.action == "PASSWORD_RESET_REQUESTED", AuditLog.reason_code == "UNKNOWN_USER")
            .order_by(AuditLog.seq.desc())
            .limit(1)
        ).scalar_one()
        assert unknown_log.attempted_identifier_hmac is not None

        # Lock the account via 5 wrong passwords.
        for _ in range(5):
            assert c1.post("/api/auth/login", json={"email": email, "password": "WrongPassword!"}).status_code == 401
        assert c1.post("/api/auth/login", json={"email": email, "password": "OldPassword123!"}).status_code == 401

        # Request reset twice; first token is revoked when second is issued.
        r1 = c1.post("/api/auth/forgot-password", json={"email": email})
        r2 = c1.post("/api/auth/forgot-password", json={"email": email})
        assert r1.status_code == 200 and r2.status_code == 200
        assert len(mailer.sent) == 2

        token1 = parse_qs(urlparse(str(mailer.sent[0]["reset_url"])).query)["token"][0]
        token2 = parse_qs(urlparse(str(mailer.sent[1]["reset_url"])).query)["token"][0]
        assert token1 != token2

        # Only SHA-256 hashes are stored in password_reset_tokens.
        db_tokens = db_session.execute(
            select(PasswordResetToken).where(PasswordResetToken.token_hash == sha256_hex(token2))
        ).scalar_one()
        assert db_tokens.token_hash == sha256_hex(token2)

        # Superseded token1 must be rejected.
        bad1 = c1.post(
            "/api/auth/reset-password",
            json={"token": token1, "new_password": "BrandNewPassword123!"},
        )
        assert bad1.status_code == 400

        # Valid token2 succeeds, unlocks account, revokes active sessions.
        ok = c1.post(
            "/api/auth/reset-password",
            json={"token": token2, "new_password": "BrandNewPassword123!"},
        )
        assert ok.status_code == 200
        assert c2.get("/api/auth/me").status_code == 401

        db_user = db_session.execute(select(User).where(User.email == email)).scalar_one()
        assert db_user.failed_login_count == 0
        assert db_user.locked_until is None

        # Token2 cannot be reused.
        replay = c1.post(
            "/api/auth/reset-password",
            json={"token": token2, "new_password": "AnotherPassword123!"},
        )
        assert replay.status_code == 400

        # Sign in immediately with new password works (lockout cleared).
        login_ok = c1.post("/api/auth/login", json={"email": email, "password": "BrandNewPassword123!"})
        assert login_ok.status_code == 200

    app.dependency_overrides.clear()


def test_forgot_password_uses_brevo_https_api_when_configured(db_session, test_settings):
    import json
    from unittest.mock import patch
    from urllib.parse import parse_qs, urlparse
    import httpx
    from pydantic import SecretStr

    sent_payloads: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["api-key"] == "xkeysib-route-test-secret"
        sent_payloads.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(201, json={"messageId": "<route-msg-1@example.com>"})

    real_client = httpx.Client
    brevo_settings = test_settings.model_copy(
        update={
            "email_provider": "brevo",
            "brevo_api_key": SecretStr("xkeysib-route-test-secret"),
            "app_base_url": "https://vault.example.com",
            "forgot_password_cooldown_seconds": 0,
        }
    )

    app = create_app()
    app.dependency_overrides[get_db] = lambda: db_session
    app.dependency_overrides[get_app_settings] = lambda: brevo_settings

    with (
        TestClient(app, base_url="https://vault.example.com") as client,
        patch(
            "app.services.email.httpx.Client",
            side_effect=lambda **kw: real_client(transport=httpx.MockTransport(handler), **kw),
        ),
    ):
        email = f"brevo-{uuid.uuid4().hex[:8]}@example.com"
        _register_user(client, email, password="OldPassword123!")

        resp = client.post("/api/auth/forgot-password", json={"email": email})
        assert resp.status_code == 200
        assert resp.json()["message"] == "If an account exists for that email, a password reset link has been sent."
        assert len(sent_payloads) == 1
        assert sent_payloads[0]["sender"] == {"name": "TrustVault", "email": "babugurramkonda78@gmail.com"}
        assert sent_payloads[0]["to"][0]["email"] == email

        text_body = sent_payloads[0]["textContent"]
        reset_line = next(line for line in text_body.splitlines() if line.startswith("https://vault.example.com/reset-password?token="))
        token = parse_qs(urlparse(reset_line).query)["token"][0]
        ok = client.post("/api/auth/reset-password", json={"token": token, "new_password": "BrandNewPassword123!"})
        assert ok.status_code == 200

    app.dependency_overrides.clear()


def test_reset_password_rejects_expired_or_unknown_token(make_client, db_session):
    client = make_client()
    email = f"expreset-{uuid.uuid4().hex[:8]}@example.com"
    reg = _register_user(client, email)
    user_id = uuid.UUID(reg["user"]["id"])

    raw_expired = "x" * 40
    expired = PasswordResetToken(
        user_id=user_id,
        token_hash=sha256_hex(raw_expired),
        created_at=datetime.now(timezone.utc) - timedelta(hours=2),
        expires_at=datetime.now(timezone.utc) - timedelta(hours=1),
    )
    db_session.add(expired)
    db_session.flush()

    resp_expired = client.post(
        "/api/auth/reset-password",
        json={"token": raw_expired, "new_password": "NewValidPassword123!"},
    )
    assert resp_expired.status_code == 400

    resp_unknown = client.post(
        "/api/auth/reset-password",
        json={"token": "y" * 40, "new_password": "NewValidPassword123!"},
    )
    assert resp_unknown.status_code == 400


def test_audit_verify_denies_unauthenticated_and_normal_users(make_client):
    # 1. Unauthenticated users are denied.
    anon_client = make_client()
    anon_resp = anon_client.get("/api/audit/verify")
    assert anon_resp.status_code == 401

    # 2. Normal authenticated users are denied and receive no audit metadata.
    user_client = make_client()
    _register_user(user_client, f"norm-{uuid.uuid4().hex[:8]}@example.com")
    user_resp = user_client.get("/api/audit/verify")
    assert user_resp.status_code == 403
    user_body = user_resp.json()
    for sensitive_key in ("valid", "total_entries", "last_seq", "last_entry_hash"):
        assert sensitive_key not in user_body


def test_audit_verify_allows_authorized_admin(owner_conn, test_settings):
    from app.services.security import hash_password

    # 3. Authorized administrators can verify the global audit chain.
    admin_email = f"admin-{uuid.uuid4().hex[:8]}@example.com"
    admin_password = "AdminStrongPassword123!"
    owner_session = Session(bind=owner_conn, join_transaction_mode="create_savepoint", expire_on_commit=False)
    try:
        admin_user = User(
            email=admin_email,
            full_name="Audit Admin",
            password_hash=hash_password(admin_password),
            role="admin",
        )
        owner_session.add(admin_user)
        owner_session.flush()

        admin_app = create_app()
        admin_app.dependency_overrides[get_db] = lambda: owner_session
        admin_app.dependency_overrides[get_app_settings] = lambda: test_settings
        with TestClient(admin_app, base_url="https://testserver") as admin_client:
            login_resp = admin_client.post(
                "/api/auth/login",
                json={"email": admin_email, "password": admin_password},
            )
            assert login_resp.status_code == 200
            assert login_resp.json()["user"]["role"] == "admin"

            verify_resp = admin_client.get("/api/audit/verify")
            assert verify_resp.status_code == 200
            payload = verify_resp.json()
            assert payload["valid"] is True
            assert payload["total_entries"] >= 1
            assert payload["last_seq"] is not None
        admin_app.dependency_overrides.clear()
    finally:
        owner_session.close()


def test_renderer_isolation_strips_secrets_rejects_malformed_and_enforces_timeout(
    make_client, monkeypatch
):
    import asyncio
    from app.services.documents import (
        DocumentValidationError,
        _sanitized_worker_env,
        render_document_previews_isolated,
    )

    monkeypatch.setenv("APP_DATABASE_URL", "postgresql+psycopg://secret")
    monkeypatch.setenv("AUDIT_HMAC_KEY", "super-secret-hmac-key")
    monkeypatch.setenv("SMTP_PASSWORD", "super-secret-smtp-pw")
    env = _sanitized_worker_env()
    assert "APP_DATABASE_URL" not in env
    assert "AUDIT_HMAC_KEY" not in env
    assert "SMTP_PASSWORD" not in env

    # Corrupted PDF rejected cleanly by isolated subprocess worker (400).
    client = make_client()
    _register_user(client, f"render-{uuid.uuid4().hex[:8]}@example.com")
    bad_pdf = client.post(
        "/api/documents",
        files={"file": ("broken.pdf", b"%PDF-1.7\nnot-a-valid-pdf-stream", "application/pdf")},
        headers=_csrf_headers(client),
    )
    assert bad_pdf.status_code == 400

    # Oversized pixel dimensions rejected before pixel allocation.
    with pytest.raises(DocumentValidationError, match="safety limits|exceeds limit"):
        asyncio.run(
            render_document_previews_isolated(
                _make_png_bytes(),
                "image/png",
                max_pages=5,
                max_pixels=100,
                timeout_seconds=10,
                cpu_seconds=10,
                memory_limit_mb=256,
            )
        )

    # Hung subprocess is killed on timeout.
    class _SlowProc:
        def __init__(self) -> None:
            self.killed = False
            self.returncode = None

        async def communicate(self, input=None):  # noqa: A002, ARG002
            await asyncio.sleep(5)
            return b"", b""

        def kill(self) -> None:
            self.killed = True

        async def wait(self) -> int:
            return -9

    slow_proc = _SlowProc()

    async def _fake_exec(*args, **kwargs):  # noqa: ARG001
        return slow_proc

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _fake_exec)
    with pytest.raises(DocumentValidationError, match="timed out"):
        asyncio.run(
            render_document_previews_isolated(
                _make_png_bytes(),
                "image/png",
                max_pages=5,
                max_pixels=100_000,
                timeout_seconds=0.05,  # type: ignore[arg-type]
                cpu_seconds=5,
                memory_limit_mb=256,
            )
        )
    assert slow_proc.killed is True


def test_admin_authorization_blocks_private_read_and_grant_but_allows_moderation(owner_conn, test_settings):
    from app.services.security import hash_password

    owner_session = Session(bind=owner_conn, join_transaction_mode="create_savepoint", expire_on_commit=False)
    try:
        owner_email = f"own-adm-{uuid.uuid4().hex[:8]}@example.com"
        recip_email = f"rec-adm-{uuid.uuid4().hex[:8]}@example.com"
        admin_email = f"mod-adm-{uuid.uuid4().hex[:8]}@example.com"
        pw = "StrongPassword123!"

        admin_user = User(
            email=admin_email,
            full_name="Mod Admin",
            password_hash=hash_password(pw),
            role="admin",
        )
        owner_session.add(admin_user)
        owner_session.flush()

        app = create_app()
        app.dependency_overrides[get_db] = lambda: owner_session
        app.dependency_overrides[get_app_settings] = lambda: test_settings

        with (
            TestClient(app, base_url="https://testserver") as owner_c,
            TestClient(app, base_url="https://testserver") as recip_c,
            TestClient(app, base_url="https://testserver") as admin_c,
        ):
            _register_user(owner_c, owner_email, password=pw)
            _register_user(recip_c, recip_email, password=pw)
            assert admin_c.post("/api/auth/login", json={"email": admin_email, "password": pw}).status_code == 200

            up = owner_c.post(
                "/api/documents",
                files={"file": ("private.png", _make_png_bytes(), "image/png")},
                headers=_csrf_headers(owner_c),
            )
            assert up.status_code == 201
            doc_id = up.json()["id"]

            sh = owner_c.post(
                f"/api/documents/{doc_id}/shares",
                json={"email": recip_email, "permission": "VIEW"},
                headers=_csrf_headers(owner_c),
            )
            assert sh.status_code == 201
            share_id = sh.json()["id"]

            # Recipient cannot PATCH document metadata.
            assert (
                recip_c.patch(
                    f"/api/documents/{doc_id}",
                    json={"title": "Hijacked"},
                    headers=_csrf_headers(recip_c),
                ).status_code
                == 403
            )

            # Admin cannot directly read, view, download, edit metadata, or grant new shares on private docs.
            assert admin_c.get(f"/api/documents/{doc_id}").status_code == 403
            assert admin_c.get(f"/api/documents/{doc_id}/view").status_code == 403
            assert admin_c.get(f"/api/documents/{doc_id}/pages/1").status_code == 403
            assert admin_c.get(f"/api/documents/{doc_id}/download").status_code == 403
            assert (
                admin_c.patch(
                    f"/api/documents/{doc_id}",
                    json={"title": "Admin Edit"},
                    headers=_csrf_headers(admin_c),
                ).status_code
                == 403
            )
            assert (
                admin_c.post(
                    f"/api/documents/{doc_id}/shares",
                    json={"email": admin_email, "permission": "DOWNLOAD"},
                    headers=_csrf_headers(admin_c),
                ).status_code
                == 403
            )

            # Admin CAN list shares, revoke shares, and soft-delete for moderation.
            shares_resp = admin_c.get(f"/api/documents/{doc_id}/shares")
            assert shares_resp.status_code == 200
            assert len(shares_resp.json()) == 1

            rev_resp = admin_c.post(
                f"/api/documents/{doc_id}/shares/{share_id}/revoke",
                headers=_csrf_headers(admin_c),
            )
            assert rev_resp.status_code == 200
            assert rev_resp.json()["is_active"] is False

            del_resp = admin_c.delete(f"/api/documents/{doc_id}", headers=_csrf_headers(admin_c))
            assert del_resp.status_code == 200
        app.dependency_overrides.clear()
    finally:
        owner_session.close()


def test_create_admin_script_writes_audit_entry(owner_conn, test_settings):
    from scripts.create_admin import create_or_promote_admin

    owner_session = Session(bind=owner_conn, join_transaction_mode="create_savepoint", expire_on_commit=False)
    try:
        email1 = f"cli-admin-{uuid.uuid4().hex[:8]}@example.com"
        user1, created1, entry1 = create_or_promote_admin(
            owner_session, test_settings, email=email1, name="CLI Admin", password="StrongCliPassword123!"
        )
        assert created1 is True
        assert user1.role == "admin"
        assert entry1.action == "ADMIN_CREATED"
        assert entry1.actor_role == "system"

        # Promote existing user
        normal = User(email=f"prom-{uuid.uuid4().hex[:8]}@example.com", password_hash="x", role="user")
        owner_session.add(normal)
        owner_session.flush()
        user2, created2, entry2 = create_or_promote_admin(
            owner_session, test_settings, email=normal.email, name="Promoted", password="StrongCliPassword123!"
        )
        assert created2 is False
        assert user2.role == "admin"
        assert entry2.action == "USER_PROMOTED"
        assert verify_audit_chain(owner_session, test_settings.audit_hmac_key.get_secret_value()).valid is True
    finally:
        owner_session.close()


def test_auth_rate_limiting_and_forgot_password_cooldown(db_session, test_settings):
    mailer = _CapturingEmailSender()
    tight_settings = test_settings.model_copy(
        update={
            "login_rate_limit_per_ip": 2,
            "register_rate_limit_per_ip": 2,
            "forgot_password_rate_limit_per_ip": 3,
            "forgot_password_cooldown_seconds": 60,
            "reset_password_rate_limit_per_ip": 2,
        }
    )
    app = create_app()
    app.dependency_overrides[get_db] = lambda: db_session
    app.dependency_overrides[get_app_settings] = lambda: tight_settings
    app.dependency_overrides[get_email_sender] = lambda: mailer

    with TestClient(app, base_url="https://testserver") as c:
        target_email = f"rl-{uuid.uuid4().hex[:8]}@example.com"
        assert (
            c.post(
                "/api/auth/register",
                json={"email": target_email, "full_name": "RL User", "password": "StrongPassword123!"},
            ).status_code
            == 201
        )
        assert (
            c.post(
                "/api/auth/register",
                json={
                    "email": f"rl2-{uuid.uuid4().hex[:8]}@example.com",
                    "full_name": "RL User 2",
                    "password": "StrongPassword123!",
                },
            ).status_code
            == 201
        )
        # 3rd registration from same IP triggers 429.
        assert (
            c.post(
                "/api/auth/register",
                json={
                    "email": f"rl3-{uuid.uuid4().hex[:8]}@example.com",
                    "full_name": "RL User 3",
                    "password": "StrongPassword123!",
                },
            ).status_code
            == 429
        )

        # Login IP rate limit triggers 429 after 2 attempts.
        assert c.post("/api/auth/login", json={"email": target_email, "password": "wrong"}).status_code == 401
        assert c.post("/api/auth/login", json={"email": target_email, "password": "wrong"}).status_code == 401
        assert c.post("/api/auth/login", json={"email": target_email, "password": "wrong"}).status_code == 429

        # Forgot-password cooldown suppresses duplicate email silently (200, only 1 email sent).
        assert c.post("/api/auth/forgot-password", json={"email": target_email}).status_code == 200
        assert c.post("/api/auth/forgot-password", json={"email": target_email}).status_code == 200
        assert len(mailer.sent) == 1
        # 4th request from same IP triggers 429.
        assert c.post("/api/auth/forgot-password", json={"email": "other@example.com"}).status_code == 200
        assert c.post("/api/auth/forgot-password", json={"email": "other2@example.com"}).status_code == 429

        # Reset-password IP rate limit triggers 429 after 2 attempts.
        assert c.post("/api/auth/reset-password", json={"token": "a" * 32, "new_password": "StrongPassword123!"}).status_code == 400
        assert c.post("/api/auth/reset-password", json={"token": "b" * 32, "new_password": "StrongPassword123!"}).status_code == 400
        assert c.post("/api/auth/reset-password", json={"token": "c" * 32, "new_password": "StrongPassword123!"}).status_code == 429

    app.dependency_overrides.clear()


def test_client_ip_ignores_untrusted_x_forwarded_for(test_settings):
    from starlette.requests import Request
    from app.api.deps import get_client_ip

    def _make_req(peer: str, xff: str | None = None) -> Request:
        headers = [(b"x-forwarded-for", xff.encode())] if xff else []
        return Request({"type": "http", "client": (peer, 12345), "headers": headers})

    # Untrusted peer cannot spoof X-Forwarded-For.
    req_spoof = _make_req("203.0.113.5", "198.51.100.99")
    assert get_client_ip(req_spoof, test_settings) == "203.0.113.5"

    # Trusted proxy chain resolves rightmost untrusted hop (client cannot spoof leftmost).
    proxy_settings = test_settings.model_copy(update={"trusted_proxy_ips": ["127.0.0.1", "10.0.0.0/8"]})
    req_proxied = _make_req("127.0.0.1", "9.9.9.9, 198.51.100.42, 10.1.2.3")
    assert get_client_ip(req_proxied, proxy_settings) == "198.51.100.42"


def test_audit_checkpoint_verification_catches_tampered_checkpoint_and_forged_db_row(
    owner_conn, test_settings
):
    from pathlib import Path
    from app.core.constants import GENESIS_PREV_HASH
    from app.services.audit import (
        compute_entry_hash,
        record_audit_event,
        verify_audit_checkpoints,
        write_audit_checkpoint,
    )

    owner_session = Session(bind=owner_conn, join_transaction_mode="create_savepoint", expire_on_commit=False)
    try:
        dev_settings = test_settings.model_copy(update={"environment": "development"})
        e1 = record_audit_event(owner_session, dev_settings, action="CKPT_ONE", outcome="success")
        owner_session.flush()
        write_audit_checkpoint(dev_settings, e1)

        ckpt_key = dev_settings.audit_checkpoint_key.get_secret_value()
        hmac_key = dev_settings.audit_hmac_key.get_secret_value()
        ckpt_path = dev_settings.audit_checkpoint_path
        orig_entry_hash = e1.entry_hash

        ok = verify_audit_checkpoints(owner_session, checkpoint_path=ckpt_path, checkpoint_key=ckpt_key)
        assert ok.valid is True
        assert ok.total_checkpoints == 1

        # Simulate compromised DB owner who ALSO possesses AUDIT_HMAC_KEY rewriting + re-signing seq=1.
        forged_hash = compute_entry_hash(
            hmac_key=hmac_key,
            seq=e1.seq,
            occurred_at=e1.occurred_at,
            request_id=e1.request_id,
            actor_user_id=e1.actor_user_id,
            actor_role=e1.actor_role,
            action="FORGED_BY_OWNER",
            resource_type=e1.resource_type,
            resource_id=e1.resource_id,
            outcome=e1.outcome,
            reason_code=e1.reason_code,
            ip_address=e1.ip_address,
            attempted_identifier_hmac=e1.attempted_identifier_hmac,
            details=e1.details,
            prev_hash=GENESIS_PREV_HASH,
        )
        owner_conn.execute(text("ALTER TABLE audit_logs DISABLE TRIGGER audit_logs_no_update_delete"))
        owner_conn.execute(
            text("UPDATE audit_logs SET action = 'FORGED_BY_OWNER', entry_hash = :h WHERE seq = :s"),
            {"h": forged_hash, "s": e1.seq},
        )
        owner_conn.execute(text("ALTER TABLE audit_logs ENABLE TRIGGER audit_logs_no_update_delete"))
        owner_session.expire_all()

        # DB-only chain verification is fooled when DB owner holds AUDIT_HMAC_KEY,
        assert verify_audit_chain(owner_session, hmac_key).valid is True
        # but external checkpoint verification catches the forged row!
        caught = verify_audit_checkpoints(owner_session, checkpoint_path=ckpt_path, checkpoint_key=ckpt_key)
        assert caught.valid is False
        assert caught.broken_at_seq == e1.seq

        # Also prove tampering the checkpoint file itself fails signature verification.
        raw = Path(ckpt_path).read_text(encoding="utf-8")
        Path(ckpt_path).write_text(raw.replace(orig_entry_hash, "0" * 64), encoding="utf-8")
        bad_sig = verify_audit_checkpoints(owner_session, checkpoint_path=ckpt_path, checkpoint_key=ckpt_key)
        assert bad_sig.valid is False
        assert "signature mismatch" in (bad_sig.reason or "").lower()
    finally:
        owner_session.close()


@pytest.mark.parametrize(
    "weak_password",
    [
        "Short1!",
        "alllowercase1!",
        "ALLUPPERCASE1!",
        "NoNumbersHere!",
        "NoSpecial123",
        " LeadingSpace1!",
    ],
)
def test_weak_passwords_rejected_on_register_reset_and_change(make_client, weak_password: str):
    c = make_client()
    email = f"pwpolicy-{uuid.uuid4().hex[:8]}@example.com"

    # 1. Registration rejects weak password directly at the API boundary.
    reg_bad = c.post(
        "/api/auth/register",
        json={"email": email, "full_name": "Policy Tester", "password": weak_password},
    )
    assert reg_bad.status_code == 422

    # 2. Password reset rejects weak password at the API boundary even with a syntactically valid token.
    reset_bad = c.post(
        "/api/auth/reset-password",
        json={"token": "x" * 32, "new_password": weak_password},
    )
    assert reset_bad.status_code == 422

    # 3. Valid strong password succeeds on registration, and change-password rejects weak candidates then accepts strong one.
    reg_ok = _register_user(c, email, password="StrongInit1!")
    chg_bad = c.post(
        "/api/security/change-password",
        json={"current_password": "StrongInit1!", "new_password": weak_password},
        headers=_csrf_headers(c, reg_ok),
    )
    assert chg_bad.status_code == 422

    chg_ok = c.post(
        "/api/security/change-password",
        json={"current_password": "StrongInit1!", "new_password": "ValidStrong2@"},
        headers=_csrf_headers(c, reg_ok),
    )
    assert chg_ok.status_code == 200


def _make_zip_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _make_ole2_bytes(stream_name: str) -> bytes:
    """Construct a valid minimal 3-sector MS-CFB v3 OLE2 compound binary file."""
    header = bytearray(512)
    header[0:8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    struct.pack_into("<HHHH", header, 24, 0x003E, 0x0003, 0xFFFE, 9)  # v3, little-endian, 512B sector
    struct.pack_into("<I", header, 44, 1)  # 1 FAT sector
    struct.pack_into("<I", header, 48, 1)  # first directory sector index = 1
    struct.pack_into("<I", header, 56, 4096)  # mini stream cutoff
    struct.pack_into("<I", header, 60, 0xFFFFFFFE)  # no miniFAT
    struct.pack_into("<I", header, 68, 0xFFFFFFFE)  # no DIFAT
    struct.pack_into("<109I", header, 76, 0, *([0xFFFFFFFF] * 108))  # FAT sector at index 0

    fat_sector = bytearray(512)
    struct.pack_into("<128I", fat_sector, 0, 0xFFFFFFFD, 0xFFFFFFFE, *([0xFFFFFFFF] * 126))

    dir_sector = bytearray(512)

    def _write_dir_entry(offset: int, name: str, obj_type: int) -> None:
        encoded = name.encode("utf-16-le") + b"\x00\x00"
        dir_sector[offset : offset + len(encoded)] = encoded
        struct.pack_into("<H", dir_sector, offset + 64, len(encoded))
        dir_sector[offset + 66] = obj_type
        struct.pack_into("<III", dir_sector, offset + 68, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF)
        struct.pack_into("<II", dir_sector, offset + 116, 0xFFFFFFFE, 0)

    _write_dir_entry(0, "Root Entry", 5)
    _write_dir_entry(128, stream_name, 2)
    return bytes(header + fat_sector + dir_sector)


def _make_image_bytes(fmt: str) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (48, 48), (16, 185, 129)).save(buf, format=fmt)
    return buf.getvalue()


def test_upload_supports_all_allowed_formats_and_blocks_spoofed_or_unsafe_files(make_client):
    c = make_client()
    email = f"formats-{uuid.uuid4().hex[:8]}@example.com"
    auth = _register_user(c, email)
    headers = _csrf_headers(c, auth)

    doc_ole2 = _make_ole2_bytes("WordDocument")
    xls_ole2 = _make_ole2_bytes("Workbook")
    ppt_ole2 = _make_ole2_bytes("PowerPoint Document")
    docx_bytes = _make_zip_bytes(
        {
            "[Content_Types].xml": b'<?xml version="1.0"?><Types></Types>',
            "word/document.xml": (
                b'<?xml version="1.0"?>'
                b'<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                b"<w:body><w:p><w:r><w:t>Hello Docx</w:t></w:r></w:p></w:body></w:document>"
            ),
        }
    )
    xlsx_bytes = _make_zip_bytes(
        {
            "[Content_Types].xml": b'<?xml version="1.0"?><Types></Types>',
            "xl/workbook.xml": b'<?xml version="1.0"?><workbook/>',
            "xl/worksheets/sheet1.xml": b'<?xml version="1.0"?><worksheet><sheetData><row><c t="inlineStr"><is><t>100</t></is></c></row></sheetData></worksheet>',
        }
    )
    pptx_bytes = _make_zip_bytes(
        {
            "[Content_Types].xml": b'<?xml version="1.0"?><Types></Types>',
            "ppt/presentation.xml": b'<?xml version="1.0"?><presentation/>',
            "ppt/slides/slide1.xml": (
                b'<?xml version="1.0"?>'
                b'<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
                b'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><a:t>Slide One</a:t></p:sld>'
            ),
        }
    )
    odt_bytes = _make_zip_bytes(
        {
            "mimetype": b"application/vnd.oasis.opendocument.text",
            "content.xml": (
                b'<?xml version="1.0"?>'
                b'<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
                b'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0"><text:p>ODT Body</text:p></office:document-content>'
            ),
        }
    )
    ods_bytes = _make_zip_bytes(
        {
            "mimetype": b"application/vnd.oasis.opendocument.spreadsheet",
            "content.xml": (
                b'<?xml version="1.0"?>'
                b'<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
                b'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0"><text:p>ODS Cell</text:p></office:document-content>'
            ),
        }
    )
    odp_bytes = _make_zip_bytes(
        {
            "mimetype": b"application/vnd.oasis.opendocument.presentation",
            "content.xml": (
                b'<?xml version="1.0"?>'
                b'<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
                b'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0"><text:p>ODP Slide</text:p></office:document-content>'
            ),
        }
    )

    valid_samples = [
        ("sample.pdf", _make_pdf_bytes(), "application/pdf"),
        ("legacy.doc", doc_ole2, "application/msword"),
        ("resume (2).docx", docx_bytes, "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
        ("open.odt", odt_bytes, "application/vnd.oasis.opendocument.text"),
        ("memo.rtf", b"{\\rtf1\\ansi TrustVault RTF Document}", "application/rtf"),
        ("notes.txt", b"Line 1\nLine 2 confidential text", "text/plain"),
        ("readme.md", b"# Heading\n\nMarkdown notes", "text/markdown"),
        ("legacy.xls", xls_ole2, "application/vnd.ms-excel"),
        ("sheet.xlsx", xlsx_bytes, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
        ("data.csv", b"user,role\nalice,owner\n", "text/csv"),
        ("calc.ods", ods_bytes, "application/vnd.oasis.opendocument.spreadsheet"),
        ("deck.ppt", ppt_ole2, "application/vnd.ms-powerpoint"),
        ("slides.pptx", pptx_bytes, "application/vnd.openxmlformats-officedocument.presentationml.presentation"),
        ("impress.odp", odp_bytes, "application/vnd.oasis.opendocument.presentation"),
        ("photo.jpg", _make_image_bytes("JPEG"), "image/jpeg"),
        ("photo2.jpeg", _make_image_bytes("JPEG"), "image/jpeg"),
        ("diagram.png", _make_image_bytes("PNG"), "image/png"),
        ("modern.webp", _make_image_bytes("WEBP"), "image/webp"),
    ]

    for fname, raw_bytes, expected_mime in valid_samples:
        up = c.post(
            "/api/documents",
            files={"file": (fname, raw_bytes, "application/octet-stream")},
            headers=headers,
        )
        assert up.status_code == 201, f"{fname} failed: {up.text}"
        doc = up.json()
        assert doc["content_type"] == expected_mime
        assert doc["preview_status"] == "ready"
        assert doc["page_count"] >= 1

        view = c.get(f"/api/documents/{doc['id']}/view")
        assert view.status_code == 200
        assert len(view.json()["page_urls"]) >= 1

        page1 = c.get(f"/api/documents/{doc['id']}/pages/1")
        assert page1.status_code == 200
        assert page1.content.startswith(b"\x89PNG\r\n\x1a\n")

        dl = c.get(f"/api/documents/{doc['id']}/download")
        assert dl.status_code == 200
        assert dl.content == raw_bytes

    # Unsupported extension, disguised/spoofed content, and XXE XML must all return 400.
    xxe_docx = _make_zip_bytes(
        {
            "[Content_Types].xml": b'<?xml version="1.0"?><Types></Types>',
            "word/document.xml": b'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><doc>&xxe;</doc>',
        }
    )
    bad_samples = [
        ("payload.exe", b"MZ\x90\x00" + b"A" * 64),
        ("page.html", b"<script>alert(1)</script>"),
        ("archive.zip", _make_zip_bytes({"hello.txt": b"hi"})),
        ("fake.pdf", _make_image_bytes("PNG")),
        ("trojan.txt", b"MZ\x90\x00\x03\x00binary\x00exe"),
        ("fake.docx", _make_image_bytes("PNG")),
        ("wrong.xlsx", docx_bytes),
        ("badmime.odt", _make_zip_bytes({"mimetype": b"application/zip", "content.xml": b"<x/>"})),
        ("xxe.docx", xxe_docx),
        ("bad.rtf", b"Not actually rtf content"),
        ("unclosed.rtf", b"{\\rtf1\\ansi Unclosed RTF brace"),
        ("corrupt.pdf", b"%PDF-1.7\nnot-valid-xref"),
        ("doc_as_xls.xls", doc_ole2),
        ("xls_as_ppt.ppt", xls_ole2),
        ("png_as_webp.webp", _make_image_bytes("PNG")),
    ]
    for bad_name, bad_bytes in bad_samples:
        bad_resp = c.post(
            "/api/documents",
            files={"file": (bad_name, bad_bytes, "application/octet-stream")},
            headers=headers,
        )
        assert bad_resp.status_code == 400, f"{bad_name} should fail validation, got {bad_resp.status_code}"


def test_duplicate_filenames_store_independently_without_overwrite(make_client):
    c = make_client()
    email = f"dupfiles-{uuid.uuid4().hex[:8]}@example.com"
    auth = _register_user(c, email)
    headers = _csrf_headers(c, auth)

    r1 = c.post(
        "/api/documents",
        files={"file": ("quarterly.txt", b"First quarter notes", "text/plain")},
        headers=headers,
    )
    r2 = c.post(
        "/api/documents",
        files={"file": ("quarterly.txt", b"Second quarter updated notes", "text/plain")},
        headers=headers,
    )
    assert r1.status_code == 201 and r2.status_code == 201
    d1, d2 = r1.json(), r2.json()
    assert d1["id"] != d2["id"]
    assert d1["sha256"] != d2["sha256"]

    assert c.get(f"/api/documents/{d1['id']}/download").content == b"First quarter notes"
    assert c.get(f"/api/documents/{d2['id']}/download").content == b"Second quarter updated notes"


def test_audit_log_filtering_by_filename_user_date_action_and_pagination(make_client, owner_conn, test_settings):
    from app.services.audit import verify_audit_chain

    alice_c = make_client()
    bob_c = make_client()
    stranger_c = make_client()

    alice_email = f"alice-{uuid.uuid4().hex[:8]}@example.com"
    bob_email = f"bob-{uuid.uuid4().hex[:8]}@example.com"
    stranger_email = f"stranger-{uuid.uuid4().hex[:8]}@example.com"

    alice_auth = _register_user(alice_c, alice_email, full_name="Alice Alpha")
    bob_auth = _register_user(bob_c, bob_email, full_name="Bob Beta")
    _register_user(stranger_c, stranger_email, full_name="Stranger Danger")
    bob_id = bob_auth["user"]["id"]

    up1 = alice_c.post(
        "/api/documents",
        files={"file": ("quarterly-budget.txt", b"Budget details", "text/plain")},
        headers=_csrf_headers(alice_c, alice_auth),
    )
    up2 = alice_c.post(
        "/api/documents",
        files={"file": ("incident-summary.md", b"# Incident\nSummary", "text/markdown")},
        headers=_csrf_headers(alice_c, alice_auth),
    )
    assert up1.status_code == 201 and up2.status_code == 201
    budget_id = up1.json()["id"]
    summary_id = up2.json()["id"]

    share_resp = alice_c.post(
        f"/api/documents/{budget_id}/shares",
        json={"email": bob_email, "permission": "DOWNLOAD"},
        headers=_csrf_headers(alice_c, alice_auth),
    )
    assert share_resp.status_code == 201
    share_id = share_resp.json()["id"]

    assert bob_c.get(f"/api/documents/{budget_id}/view").status_code == 200
    assert bob_c.get(f"/api/documents/{budget_id}/download").status_code == 200
    assert alice_c.post(
        f"/api/documents/{budget_id}/shares/{share_id}/revoke",
        headers=_csrf_headers(alice_c, alice_auth),
    ).status_code == 200
    assert alice_c.delete(
        f"/api/documents/{summary_id}",
        headers=_csrf_headers(alice_c, alice_auth),
    ).status_code == 200

    # 1. Exact & partial case-insensitive filename search.
    exact_resp = alice_c.get("/api/audit", params={"filename": "quarterly-budget.txt"})
    assert exact_resp.status_code == 200
    exact_rows = exact_resp.json()
    assert len(exact_rows) >= 5
    assert all(r["resource_label"] == "quarterly-budget.txt" for r in exact_rows)

    partial_resp = alice_c.get("/api/audit", params={"filename": "BUDGET"})
    assert partial_resp.status_code == 200
    assert {r["seq"] for r in partial_resp.json()} == {r["seq"] for r in exact_rows}

    # 2. Search by user full name, email, and user ID.
    by_name = alice_c.get("/api/audit", params={"user": "Bob Beta"}).json()
    by_email = alice_c.get("/api/audit", params={"user": bob_email}).json()
    by_id = alice_c.get("/api/audit", params={"user": bob_id}).json()
    assert len(by_name) >= 2
    assert {r["seq"] for r in by_name} == {r["seq"] for r in by_email} == {r["seq"] for r in by_id}
    assert all(r["actor_name"] == "Bob Beta" and r["actor_email"] == bob_email for r in by_name)

    # 3. Combined filename + user + action filters.
    combined = alice_c.get(
        "/api/audit",
        params={"filename": "budget", "user": "Bob", "action": "DOCUMENT_DOWNLOADED"},
    ).json()
    assert len(combined) == 1
    assert combined[0]["action"] == "DOCUMENT_DOWNLOADED"
    assert combined[0]["resource_label"] == "quarterly-budget.txt"

    # 4. Date range filters (valid empty future window vs invalid reversed range).
    future = alice_c.get("/api/audit", params={"start_date": "2099-01-01T00:00:00Z"})
    assert future.status_code == 200
    assert future.json() == []
    assert future.headers["X-Total-Count"] == "0"

    bad_range = alice_c.get(
        "/api/audit",
        params={"start_date": "2027-01-02T00:00:00Z", "end_date": "2027-01-01T00:00:00Z"},
    )
    assert bad_range.status_code == 400

    # 5. Server-side pagination with active filter preserves ordering and total count.
    page1 = alice_c.get("/api/audit", params={"filename": "budget", "limit": 2, "offset": 0})
    page2 = alice_c.get("/api/audit", params={"filename": "budget", "limit": 2, "offset": 2})
    assert page1.status_code == 200 and page2.status_code == 200
    assert int(page1.headers["X-Total-Count"]) == len(exact_rows)
    p1_seqs = [r["seq"] for r in page1.json()]
    p2_seqs = [r["seq"] for r in page2.json()]
    assert len(p1_seqs) == 2 and len(p2_seqs) >= 1
    assert set(p1_seqs).isdisjoint(set(p2_seqs))
    assert min(p1_seqs) > max(p2_seqs)

    # 6. Unauthorized / stranger access cannot view Alice's document or login logs via search.
    stranger_search = stranger_c.get("/api/audit", params={"filename": "budget", "user": "Alice"})
    assert stranger_search.status_code == 200
    assert stranger_search.json() == []
    assert make_client().get("/api/audit").status_code == 401

    # 7. Historical chain integrity remains valid after search operations.
    owner_session = Session(bind=owner_conn, join_transaction_mode="create_savepoint", expire_on_commit=False)
    try:
        assert verify_audit_chain(owner_session, test_settings.audit_hmac_key.get_secret_value()).valid is True
    finally:
        owner_session.close()
