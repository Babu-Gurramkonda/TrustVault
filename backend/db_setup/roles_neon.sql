-- =============================================================================
-- TrustVault: Neon / Managed PostgreSQL role setup (preserves local roles.sql).
-- Run ONCE connected to your existing Neon database as the Neon admin/owner role:
--   1. Replace passwords or set them immediately via ALTER ROLE ... PASSWORD '...';
--   2. Run `alembic upgrade head` using MIGRATION_DATABASE_URL (trustvault_owner).
-- =============================================================================
\set ON_ERROR_STOP on

CREATE ROLE trustvault_owner        LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE trustvault_app          LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE trustvault_audit_reader LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;

ALTER ROLE trustvault_app SET statement_timeout = '30s';
ALTER ROLE trustvault_app SET idle_in_transaction_session_timeout = '60s';
ALTER ROLE trustvault_audit_reader SET default_transaction_read_only = on;

-- Allow Neon admin role to transfer public schema ownership to trustvault_owner.
GRANT trustvault_owner TO CURRENT_USER;
ALTER SCHEMA public OWNER TO trustvault_owner;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO trustvault_app, trustvault_audit_reader;
GRANT USAGE, CREATE ON SCHEMA public TO trustvault_owner;
