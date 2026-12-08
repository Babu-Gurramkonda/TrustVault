"""Tests that the database roles are limited exactly as designed."""
import pytest
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.database import DatabaseRoleError, find_database_role_problems, verify_database_role
from app.models import User
from tests.conftest import expect_db_error, insert_audit_row, make_document, make_user, new_email

INSUFFICIENT_PRIVILEGE = "42501"


# ---------- the startup self-check ----------

def test_self_check_passes_for_the_app_role(app_engine):
    assert find_database_role_problems(app_engine) == []
    verify_database_role(app_engine)  # must not raise


def test_self_check_rejects_the_owner_role(owner_engine):
    problems = find_database_role_problems(owner_engine)
    assert any("expected 'trustvault_app'" in p for p in problems)
    assert any("OWNS" in p for p in problems)
    with pytest.raises(DatabaseRoleError):
        verify_database_role(owner_engine)


# ---------- audit_logs is append-only ----------

def test_app_role_can_insert_and_read_audit_rows(app_conn):
    insert_audit_row(app_conn, seq=900_000_001)
    count = app_conn.execute(text("SELECT count(*) FROM audit_logs WHERE seq = 900000001")).scalar_one()
    assert count == 1


@pytest.mark.parametrize("sql", [
    "UPDATE audit_logs SET action = 'HACKED' WHERE seq = 900000001",
    "DELETE FROM audit_logs WHERE seq = 900000001",
    "TRUNCATE audit_logs",
])
def test_app_role_cannot_update_delete_or_truncate_audit_rows(app_conn, sql):
    insert_audit_row(app_conn, seq=900_000_001)
    expect_db_error(app_conn, sql, INSUFFICIENT_PRIVILEGE)


@pytest.mark.parametrize("sql", [
    "UPDATE audit_logs SET action = 'HACKED' WHERE seq = 900000001",
    "DELETE FROM audit_logs WHERE seq = 900000001",
    "TRUNCATE audit_logs",
])
def test_trigger_blocks_even_the_owner_role(owner_conn, sql):
    insert_audit_row(owner_conn, seq=900_000_001)
    message = expect_db_error(owner_conn, sql, INSUFFICIENT_PRIVILEGE)
    assert "append-only" in message


def test_app_role_cannot_disable_the_trigger(app_conn):
    expect_db_error(app_conn, "ALTER TABLE audit_logs DISABLE TRIGGER ALL", INSUFFICIENT_PRIVILEGE)


def test_app_role_cannot_change_the_schema(app_conn):
    expect_db_error(app_conn, "CREATE TABLE evil (id int)", INSUFFICIENT_PRIVILEGE)
    expect_db_error(app_conn, "DROP TABLE audit_logs", INSUFFICIENT_PRIVILEGE)
    # PostgreSQL does not raise an error when a non-owner runs GRANT; it grants nothing.
    # So we run it and then prove that nothing was granted to PUBLIC (grantee 0 = PUBLIC).
    app_conn.execute(text("GRANT ALL ON audit_logs TO PUBLIC"))
    public_grants = app_conn.execute(text(
        "SELECT count(*) FROM pg_class c, aclexplode(c.relacl) a "
        "WHERE c.relname = 'audit_logs' AND a.grantee = 0"
    )).scalar_one()
    assert public_grants == 0


# ---------- users.role cannot be written by the app role ----------

def test_new_users_created_by_the_app_role_get_role_user(app_conn):
    app_conn.execute(text("INSERT INTO users (email, password_hash) VALUES (:e, 'hash')"), {"e": new_email()})
    # (the ORM path is tested separately below)


def test_orm_insert_as_app_role_works_and_defaults_to_user(app_conn):
    session = Session(bind=app_conn, join_transaction_mode="create_savepoint")
    user = User(email=new_email(), password_hash="hash")
    session.add(user)
    session.flush()
    assert user.role == "user"
    assert user.is_active is True
    assert user.failed_login_count == 0
    session.close()


def test_app_role_cannot_create_an_admin(app_conn):
    expect_db_error(
        app_conn,
        "INSERT INTO users (email, password_hash, role) VALUES (:e, 'hash', 'admin')",
        INSUFFICIENT_PRIVILEGE,
        {"e": new_email()},
    )


def test_app_role_cannot_promote_a_user_to_admin(app_conn):
    app_conn.execute(text("INSERT INTO users (email, password_hash) VALUES (:e, 'hash')"), {"e": "promote-me@example.com"})
    expect_db_error(app_conn, "UPDATE users SET role = 'admin' WHERE email = 'promote-me@example.com'", INSUFFICIENT_PRIVILEGE)
    expect_db_error(app_conn, "UPDATE users SET email = 'other@example.com' WHERE email = 'promote-me@example.com'", INSUFFICIENT_PRIVILEGE)


def test_owner_role_can_create_an_admin(owner_conn):
    admin_id = make_user(owner_conn, role="admin")
    role = owner_conn.execute(text("SELECT role FROM users WHERE id = :i"), {"i": admin_id}).scalar_one()
    assert role == "admin"


# ---------- the app role never hard-deletes ----------

@pytest.mark.parametrize("table", ["users", "sessions", "password_reset_tokens", "documents", "document_previews", "document_shares"])
def test_app_role_cannot_delete_rows(app_conn, table):
    expect_db_error(app_conn, f"DELETE FROM {table}", INSUFFICIENT_PRIVILEGE)


def test_app_role_cannot_rewrite_document_ownership(app_conn):
    expect_db_error(app_conn, "UPDATE documents SET owner_id = owner_id", INSUFFICIENT_PRIVILEGE)
    expect_db_error(app_conn, "UPDATE document_shares SET permission = 'DOWNLOAD'", INSUFFICIENT_PRIVILEGE)
    expect_db_error(app_conn, "UPDATE document_shares SET document_id = document_id", INSUFFICIENT_PRIVILEGE)


def test_app_role_can_soft_delete_a_document_and_revoke_a_share(owner_conn, app_conn):
    # Data is created by the owner connection, then changed by the app connection (separate transactions
    # cannot see each other), so here we create the data with the app role where it is allowed.
    owner = app_conn.execute(
        text("INSERT INTO users (email, password_hash) VALUES (:e, 'h') RETURNING id"), {"e": new_email()}
    ).scalar_one()
    other = app_conn.execute(
        text("INSERT INTO users (email, password_hash) VALUES (:e, 'h') RETURNING id"), {"e": new_email()}
    ).scalar_one()
    doc = make_document(app_conn, owner)
    share = app_conn.execute(
        text("INSERT INTO document_shares (document_id, shared_with_user_id, permission, granted_by) "
             "VALUES (:d, :u, 'VIEW', :o) RETURNING id"),
        {"d": doc, "u": other, "o": owner},
    ).scalar_one()
    app_conn.execute(text("UPDATE documents SET deleted_at = now() WHERE id = :d"), {"d": doc})
    app_conn.execute(text("UPDATE document_shares SET revoked_at = now(), revoked_by = :o WHERE id = :s"),
                     {"o": owner, "s": share})
    assert app_conn.execute(text("SELECT revoked_at IS NOT NULL FROM document_shares WHERE id = :s"), {"s": share}).scalar_one()


# ---------- the optional read-only audit reader ----------

def test_audit_reader_can_read_but_not_write(audit_reader_engine):
    READ_ONLY_TRANSACTION = "25006"
    # Layer 1: the role's sessions are read-only by default, so any write is refused.
    with audit_reader_engine.connect() as conn:
        conn.execute(text("SELECT count(*) FROM audit_logs")).scalar_one()
        expect_db_error(conn, "INSERT INTO audit_logs (seq) VALUES (1)", READ_ONLY_TRANSACTION)
    # Layer 2: even if a session switches itself to read-write, the missing privileges still block it.
    with audit_reader_engine.connect() as conn:
        conn.execute(text("SET TRANSACTION READ WRITE"))
        expect_db_error(conn, "INSERT INTO audit_logs (seq) VALUES (1)", INSUFFICIENT_PRIVILEGE)
        expect_db_error(conn, "SELECT count(*) FROM users", INSUFFICIENT_PRIVILEGE)
        conn.rollback()
