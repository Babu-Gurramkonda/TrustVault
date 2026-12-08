-- =============================================================================
-- TrustVault: isolated test database setup.
-- Run ONCE by a PostgreSQL superuser (after db_setup/roles.sql) BEFORE pytest:
--
--   psql -U postgres -f db_setup/test_db.sql
--   MIGRATION_DATABASE_URL=postgresql+psycopg://trustvault_owner:...@localhost:5432/trustvault_test alembic upgrade head
-- =============================================================================
\set ON_ERROR_STOP on

CREATE DATABASE trustvault_test OWNER trustvault_owner;
REVOKE ALL ON DATABASE trustvault_test FROM PUBLIC;
GRANT CONNECT ON DATABASE trustvault_test TO trustvault_app, trustvault_audit_reader;

\connect trustvault_test
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO trustvault_app, trustvault_audit_reader;
GRANT USAGE, CREATE ON SCHEMA public TO trustvault_owner;
