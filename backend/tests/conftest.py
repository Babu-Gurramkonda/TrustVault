"""Shared test setup.

Database tests MUST run against an ISOLATED test database (never the dev/prod database):
  * .env.test (or env vars):
      - TEST_APP_DATABASE_URL          (trustvault_app on test DB)
      - TEST_MIGRATION_DATABASE_URL    (trustvault_owner on test DB)
      - TEST_AUDIT_READER_DATABASE_URL (optional, trustvault_audit_reader on test DB)

Every database test runs inside a transaction that is ROLLED BACK at the end, so tests leave no
data behind (important: audit_logs rows can never be deleted, even by tests).
"""
import uuid
from pathlib import Path

import pytest
from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError

import app.core.database as db_mod


class _TestDbSettings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env.test", env_file_encoding="utf-8", extra="ignore")
    test_app_database_url: SecretStr
    test_migration_database_url: SecretStr
    test_audit_reader_database_url: SecretStr | None = None


class _DevGuardSettings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")
    app_database_url: SecretStr | None = None
    environment: str = "development"


class _DevMigrationGuardSettings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env.migration", env_file_encoding="utf-8", extra="ignore")
    migration_database_url: SecretStr | None = None


def _db_identity(raw_url: str) -> tuple[str | None, int | None, str | None]:
    parsed = make_url(raw_url)
    host = parsed.host
    if host in ("localhost", "127.0.0.1", "::1"):
        host = "local"
    return host, parsed.port or 5432, parsed.database


def _load_isolated_test_urls() -> _TestDbSettings:
    if not Path(".env.test").is_file() and not (
        __import__("os").environ.get("TEST_APP_DATABASE_URL")
        and __import__("os").environ.get("TEST_MIGRATION_DATABASE_URL")
    ):
        raise RuntimeError(
            "Isolated test database is not configured. Copy .env.test.example to .env.test "
            "(or set TEST_APP_DATABASE_URL and TEST_MIGRATION_DATABASE_URL)."
        )

    test_cfg = _TestDbSettings()
    dev_cfg = _DevGuardSettings()
    if dev_cfg.environment == "production":
        raise RuntimeError("Refusing to run pytest with ENVIRONMENT=production.")

    forbidden_identities: set[tuple[str | None, int | None, str | None]] = set()
    if dev_cfg.app_database_url is not None:
        forbidden_identities.add(_db_identity(dev_cfg.app_database_url.get_secret_value()))
    dev_mig = _DevMigrationGuardSettings()
    if dev_mig.migration_database_url is not None:
        forbidden_identities.add(_db_identity(dev_mig.migration_database_url.get_secret_value()))

    for label, secret in (
        ("TEST_APP_DATABASE_URL", test_cfg.test_app_database_url),
        ("TEST_MIGRATION_DATABASE_URL", test_cfg.test_migration_database_url),
    ):
        raw = secret.get_secret_value()
        ident = _db_identity(raw)
        if ident in forbidden_identities:
            raise RuntimeError(f"{label} points to the development database! Use an isolated test database.")
        if not ident[2] or "test" not in ident[2].lower():
            raise RuntimeError(f"{label} database name ({ident[2]!r}) must contain 'test' for isolation.")
    return test_cfg


@pytest.fixture(autouse=True)
def _reset_rate_limiter_per_test():
    from app.api.deps import get_rate_limiter

    get_rate_limiter().reset()
    yield
    get_rate_limiter().reset()


@pytest.fixture(scope="session")
def test_db_urls() -> _TestDbSettings:
    return _load_isolated_test_urls()


@pytest.fixture(scope="session")
def app_engine(test_db_urls: _TestDbSettings):
    engine = create_engine(
        test_db_urls.test_app_database_url.get_secret_value(),
        pool_pre_ping=True,
        future=True,
    )
    with engine.connect():
        pass
    prev_engine = db_mod._engine
    prev_factory = db_mod._session_factory
    db_mod._engine = engine
    db_mod._session_factory = None
    try:
        yield engine
    finally:
        db_mod._engine = prev_engine
        db_mod._session_factory = prev_factory
        engine.dispose()


@pytest.fixture(scope="session")
def owner_engine(test_db_urls: _TestDbSettings):
    engine = create_engine(
        test_db_urls.test_migration_database_url.get_secret_value(),
        future=True,
    )
    with engine.connect():
        pass
    yield engine
    engine.dispose()


@pytest.fixture(scope="session")
def audit_reader_engine(test_db_urls: _TestDbSettings):
    if test_db_urls.test_audit_reader_database_url is None:
        pytest.skip("TEST_AUDIT_READER_DATABASE_URL is not set")
    engine = create_engine(
        test_db_urls.test_audit_reader_database_url.get_secret_value(),
        future=True,
    )
    with engine.connect():
        pass
    yield engine
    engine.dispose()


@pytest.fixture
def app_conn(app_engine):
    """A connection as trustvault_app inside a transaction that is always rolled back."""
    with app_engine.connect() as conn:
        transaction = conn.begin()
        yield conn
        transaction.rollback()


@pytest.fixture
def owner_conn(owner_engine):
    """A connection as trustvault_owner inside a transaction that is always rolled back."""
    with owner_engine.connect() as conn:
        transaction = conn.begin()
        yield conn
        transaction.rollback()


def expect_db_error(conn, sql: str, sqlstate: str, params: dict | None = None) -> str:
    """Run SQL that MUST fail with the given PostgreSQL error code. Returns the error message.

    A savepoint is used so the surrounding test transaction stays usable afterwards.
    """
    try:
        with conn.begin_nested():
            conn.execute(text(sql), params or {})
    except DBAPIError as exc:
        actual = getattr(exc.orig, "sqlstate", None)
        assert actual == sqlstate, f"expected SQLSTATE {sqlstate}, got {actual}: {exc.orig}"
        return str(exc.orig)
    pytest.fail(f"this SQL was expected to fail with {sqlstate} but it succeeded: {sql}")


def new_email() -> str:
    return f"user-{uuid.uuid4().hex[:12]}@example.com"


def make_user(conn, role: str = "user") -> uuid.UUID:
    """Insert a user with raw SQL (the owner connection is needed for role='admin')."""
    return conn.execute(
        text("INSERT INTO users (email, password_hash, role) VALUES (:e, 'x', :r) RETURNING id"),
        {"e": new_email(), "r": role},
    ).scalar_one()


def make_document(conn, owner_id: uuid.UUID) -> uuid.UUID:
    return conn.execute(
        text(
            "INSERT INTO documents (owner_id, original_filename, storage_key, content_type, size_bytes, sha256) "
            "VALUES (:o, 'a.pdf', :k, 'application/pdf', 10, :h) RETURNING id"
        ),
        {"o": owner_id, "k": uuid.uuid4().hex, "h": "a" * 64},
    ).scalar_one()


def insert_audit_row(conn, seq: int, prev_hash: str | None = None, entry_hash: str | None = None,
                     request_id: uuid.UUID | None = None) -> None:
    conn.execute(
        text(
            "INSERT INTO audit_logs (seq, occurred_at, request_id, action, outcome, prev_hash, entry_hash) "
            "VALUES (:s, now(), :r, 'TEST_ACTION', 'success', :p, :e)"
        ),
        {
            "s": seq,
            "r": request_id,
            "p": prev_hash or uuid.uuid4().hex + uuid.uuid4().hex,
            "e": entry_hash or uuid.uuid4().hex + uuid.uuid4().hex,
        },
    )
