"""PostgreSQL connection (as the limited application role) and a startup safety check.

The self-check is the "are we connected with the right, limited account?" test.
If someone puts the owner or superuser password in .env by mistake, the app must refuse to run.
"""
from collections.abc import Iterator

from sqlalchemy import Engine, create_engine, text
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings
from app.core.constants import APP_DB_ROLE


class DatabaseRoleError(RuntimeError):
    """The database connection is not configured safely."""


def create_app_engine() -> Engine:
    settings = get_settings()
    return create_engine(
        settings.app_database_url.get_secret_value(),
        pool_pre_ping=True,      # test a connection before using it
        pool_size=5,
        max_overflow=5,
        pool_recycle=1800,
        future=True,
    )


_engine: Engine | None = None
_session_factory: sessionmaker[Session] | None = None


def get_engine() -> Engine:
    global _engine
    if _engine is None:
        _engine = create_app_engine()
    return _engine


def get_session_factory() -> sessionmaker[Session]:
    global _session_factory
    if _session_factory is None:
        # autoflush off + no commit-expiry: services decide explicitly when to flush/commit.
        _session_factory = sessionmaker(bind=get_engine(), autoflush=False, expire_on_commit=False)
    return _session_factory


def get_db() -> Iterator[Session]:
    """One database session per request (used as a FastAPI dependency in a later milestone)."""
    session = get_session_factory()()
    try:
        yield session
    finally:
        session.close()   # anything not committed is rolled back


def find_database_role_problems(engine: Engine) -> list[str]:
    """Return a list of human-readable problems. An empty list means the connection is safe."""
    problems: list[str] = []
    with engine.connect() as conn:
        me = conn.execute(text(
            "SELECT current_user, r.rolsuper, r.rolcreaterole, r.rolcreatedb, r.rolbypassrls "
            "FROM pg_roles r WHERE r.rolname = current_user"
        )).one()
        user, is_super, can_create_role, can_create_db, bypass_rls = me

        if user != APP_DB_ROLE:
            problems.append(f"connected as '{user}', expected '{APP_DB_ROLE}'")
        if is_super:
            problems.append("role is a SUPERUSER")
        if can_create_role:
            problems.append("role can create other roles")
        if can_create_db:
            problems.append("role can create databases")
        if bypass_rls:
            problems.append("role bypasses row-level security")

        owned = conn.execute(text(
            "SELECT count(*) FROM pg_tables WHERE tableowner = current_user AND schemaname = 'public'"
        )).scalar_one()
        if owned:
            problems.append(f"role OWNS {owned} table(s); owners can disable triggers and change grants")

        if conn.execute(text("SELECT to_regclass('public.audit_logs') IS NULL")).scalar_one():
            problems.append("table audit_logs does not exist yet (run the Alembic migrations)")
            return problems

        for privilege in ("UPDATE", "REFERENCES"):
            if conn.execute(text(
                "SELECT has_any_column_privilege(current_user, 'public.audit_logs', :p)"
            ), {"p": privilege}).scalar_one():
                problems.append(f"role has {privilege} on audit_logs (must be append-only)")
        for privilege in ("DELETE", "TRUNCATE", "TRIGGER"):
            if conn.execute(text(
                "SELECT has_table_privilege(current_user, 'public.audit_logs', :p)"
            ), {"p": privilege}).scalar_one():
                problems.append(f"role has {privilege} on audit_logs (must be append-only)")
        for privilege in ("SELECT", "INSERT"):
            if not conn.execute(text(
                "SELECT has_table_privilege(current_user, 'public.audit_logs', :p)"
            ), {"p": privilege}).scalar_one():
                problems.append(f"role is missing {privilege} on audit_logs")

        for privilege in ("INSERT", "UPDATE"):
            if conn.execute(text(
                "SELECT has_column_privilege(current_user, 'public.users', 'role', :p)"
            ), {"p": privilege}).scalar_one():
                problems.append(f"role can {privilege} users.role (only the owner role may)")
    return problems


def verify_database_role(engine: Engine) -> None:
    """Raise DatabaseRoleError if the connection is unsafe. Call this when the app starts."""
    problems = find_database_role_problems(engine)
    if problems:
        raise DatabaseRoleError("Unsafe database configuration: " + "; ".join(problems))
