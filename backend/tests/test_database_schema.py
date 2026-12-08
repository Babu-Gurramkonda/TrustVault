"""Tests that the migration, the models and the real database agree with each other."""
import uuid

from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from alembic.config import Config
from sqlalchemy import text

from app.models import Base
from tests.conftest import expect_db_error, insert_audit_row, make_document, make_user

CHECK_VIOLATION = "23514"
UNIQUE_VIOLATION = "23505"


def test_database_is_at_the_latest_migration(owner_conn):
    head = ScriptDirectory.from_config(Config("alembic.ini")).get_current_head()
    current = owner_conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
    assert current == head


def test_models_match_the_migrated_database(owner_conn):
    diff = compare_metadata(MigrationContext.configure(owner_conn), Base.metadata)
    assert diff == []


def test_all_expected_tables_exist(owner_conn):
    tables = {r[0] for r in owner_conn.execute(text("SELECT tablename FROM pg_tables WHERE schemaname='public'"))}
    assert {
        "users",
        "sessions",
        "password_reset_tokens",
        "documents",
        "document_previews",
        "document_shares",
        "audit_logs",
    } <= tables


def test_public_has_no_rights_on_any_table(owner_conn):
    leaked = owner_conn.execute(text(
        "SELECT table_name FROM information_schema.role_table_grants "
        "WHERE grantee = 'PUBLIC' AND table_schema = 'public'"
    )).all()
    assert leaked == []


# ---------- users ----------

def test_email_must_be_lowercase(owner_conn):
    expect_db_error(owner_conn, "INSERT INTO users (email, password_hash) VALUES ('Bob@Example.com', 'h')", CHECK_VIOLATION)


def test_role_must_be_user_or_admin(owner_conn):
    expect_db_error(owner_conn, "INSERT INTO users (email, password_hash, role) VALUES ('a@example.com', 'h', 'root')", CHECK_VIOLATION)


def test_email_must_be_unique(owner_conn):
    owner_conn.execute(text("INSERT INTO users (email, password_hash) VALUES ('dup@example.com', 'h')"))
    expect_db_error(owner_conn, "INSERT INTO users (email, password_hash) VALUES ('dup@example.com', 'h')", UNIQUE_VIOLATION)


# ---------- documents ----------

def test_document_content_type_is_restricted(owner_conn):
    owner = make_user(owner_conn)
    expect_db_error(
        owner_conn,
        "INSERT INTO documents (owner_id, original_filename, storage_key, content_type, size_bytes, sha256) "
        "VALUES (:o, 'a.exe', 'k1', 'application/x-msdownload', 10, :h)",
        CHECK_VIOLATION, {"o": owner, "h": "a" * 64},
    )


def test_ready_preview_needs_a_page_count(owner_conn):
    doc = make_document(owner_conn, make_user(owner_conn))
    expect_db_error(owner_conn, "UPDATE documents SET preview_status = 'ready' WHERE id = :d", CHECK_VIOLATION, {"d": doc})
    owner_conn.execute(text("UPDATE documents SET preview_status = 'ready', page_count = 3 WHERE id = :d"), {"d": doc})


def test_preview_page_numbers_are_unique_per_document(owner_conn):
    doc = make_document(owner_conn, make_user(owner_conn))
    insert = "INSERT INTO document_previews (document_id, page_number, storage_key, width, height) VALUES (:d, 1, :k, 100, 100)"
    owner_conn.execute(text(insert), {"d": doc, "k": uuid.uuid4().hex})
    expect_db_error(owner_conn, insert, UNIQUE_VIOLATION, {"d": doc, "k": uuid.uuid4().hex})


# ---------- shares ----------

def _share(conn, doc, user, owner, permission="VIEW"):
    return conn.execute(
        text("INSERT INTO document_shares (document_id, shared_with_user_id, permission, granted_by) "
             "VALUES (:d, :u, :p, :o) RETURNING id"),
        {"d": doc, "u": user, "p": permission, "o": owner},
    ).scalar_one()


def test_only_one_active_share_per_user_and_document(owner_conn):
    owner, other = make_user(owner_conn), make_user(owner_conn)
    doc = make_document(owner_conn, owner)
    first = _share(owner_conn, doc, other, owner)
    expect_db_error(
        owner_conn,
        "INSERT INTO document_shares (document_id, shared_with_user_id, permission, granted_by) VALUES (:d, :u, 'DOWNLOAD', :o)",
        UNIQUE_VIOLATION, {"d": doc, "u": other, "o": owner},
    )
    # After revoking, a new active share is allowed again (history is kept as separate rows).
    owner_conn.execute(text("UPDATE document_shares SET revoked_at = now(), revoked_by = :o WHERE id = :s"), {"o": owner, "s": first})
    _share(owner_conn, doc, other, owner, "DOWNLOAD")
    rows = owner_conn.execute(text("SELECT count(*) FROM document_shares WHERE document_id = :d"), {"d": doc}).scalar_one()
    assert rows == 2


def test_share_permission_must_be_view_or_download(owner_conn):
    owner, other = make_user(owner_conn), make_user(owner_conn)
    doc = make_document(owner_conn, owner)
    expect_db_error(
        owner_conn,
        "INSERT INTO document_shares (document_id, shared_with_user_id, permission, granted_by) VALUES (:d, :u, 'OWN', :o)",
        CHECK_VIOLATION, {"d": doc, "u": other, "o": owner},
    )


def test_revoked_at_and_revoked_by_must_be_set_together(owner_conn):
    owner, other = make_user(owner_conn), make_user(owner_conn)
    doc = make_document(owner_conn, owner)
    share = _share(owner_conn, doc, other, owner)
    expect_db_error(owner_conn, "UPDATE document_shares SET revoked_at = now() WHERE id = :s", CHECK_VIOLATION, {"s": share})


# ---------- sessions ----------

def test_session_token_hash_must_be_sha256_hex(owner_conn):
    user = make_user(owner_conn)
    expect_db_error(
        owner_conn,
        "INSERT INTO sessions (user_id, token_hash, csrf_token_hash, expires_at) "
        "VALUES (:u, 'raw-cookie-value', :c, now() + interval '1 hour')",
        CHECK_VIOLATION, {"u": user, "c": "b" * 64},
    )


def test_password_reset_token_hash_must_be_sha256_hex(owner_conn):
    user = make_user(owner_conn)
    expect_db_error(
        owner_conn,
        "INSERT INTO password_reset_tokens (user_id, token_hash, expires_at) "
        "VALUES (:u, 'raw-reset-token', now() + interval '30 minutes')",
        CHECK_VIOLATION, {"u": user},
    )


# ---------- audit chain rules ----------

def test_genesis_rule(owner_conn):
    zero, other = "0" * 64, "1" * 64
    expect_db_error(  # entry 1 must have the all-zero previous hash
        owner_conn,
        "INSERT INTO audit_logs (seq, occurred_at, action, outcome, prev_hash, entry_hash) VALUES (1, now(), 'X', 'success', :p, :e)",
        CHECK_VIOLATION, {"p": other, "e": "2" * 64},
    )
    expect_db_error(  # any later entry must NOT use the all-zero previous hash
        owner_conn,
        "INSERT INTO audit_logs (seq, occurred_at, action, outcome, prev_hash, entry_hash) VALUES (2, now(), 'X', 'success', :p, :e)",
        CHECK_VIOLATION, {"p": zero, "e": "3" * 64},
    )
    insert_audit_row(owner_conn, seq=1, prev_hash=zero)  # a correct genesis entry is accepted


def test_two_entries_cannot_share_the_same_previous_hash(owner_conn):
    parent = "4" * 64
    insert_audit_row(owner_conn, seq=900_000_010, prev_hash=parent)
    expect_db_error(
        owner_conn,
        "INSERT INTO audit_logs (seq, occurred_at, action, outcome, prev_hash, entry_hash) VALUES (900000011, now(), 'X', 'success', :p, :e)",
        UNIQUE_VIOLATION, {"p": parent, "e": "5" * 64},
    )


def test_one_request_cannot_create_two_audit_entries(owner_conn):
    request_id = uuid.uuid4()
    insert_audit_row(owner_conn, seq=900_000_020, request_id=request_id)
    expect_db_error(
        owner_conn,
        "INSERT INTO audit_logs (seq, occurred_at, request_id, action, outcome, prev_hash, entry_hash) "
        "VALUES (900000021, now(), :r, 'X', 'success', :p, :e)",
        UNIQUE_VIOLATION, {"r": request_id, "p": "6" * 64, "e": "7" * 64},
    )


def test_audit_hashes_must_be_hex(owner_conn):
    expect_db_error(
        owner_conn,
        "INSERT INTO audit_logs (seq, occurred_at, action, outcome, prev_hash, entry_hash) VALUES (900000030, now(), 'X', 'success', 'zzz', :e)",
        CHECK_VIOLATION, {"e": "8" * 64},
    )


def test_failed_login_entries_may_have_no_user(owner_conn):
    owner_conn.execute(text(
        "INSERT INTO audit_logs (seq, occurred_at, action, outcome, reason_code, attempted_identifier_hmac, prev_hash, entry_hash) "
        "VALUES (900000040, now(), 'LOGIN_FAILED', 'failure', 'UNKNOWN_USER', :h, :p, :e)"),
        {"h": "9" * 64, "p": "a" * 64, "e": "b" * 64},
    )
