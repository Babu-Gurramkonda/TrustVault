-- =============================================================================
-- TrustVault: one-time database and role setup.
-- Run ONCE by a PostgreSQL superuser (e.g. the "postgres" account), BEFORE the migrations.
--
--   psql -U postgres -f db_setup/roles.sql
--
-- This file contains NO passwords. Set them afterwards (hidden prompt, see README):
--   \password trustvault_owner
--   \password trustvault_app
--   \password trustvault_audit_reader
-- =============================================================================
\set ON_ERROR_STOP on

-- Three roles, none of them a superuser.
--   trustvault_owner         owns the tables; used ONLY for migrations and the first-admin command
--   trustvault_app           used by the running web app; limited rights (granted by the migration)
--   trustvault_audit_reader  read-only; used by the audit verification script
CREATE ROLE trustvault_owner        LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE trustvault_app          LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE trustvault_audit_reader LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;

-- Safety nets: a runaway query or a forgotten open transaction is cut off automatically.
ALTER ROLE trustvault_app SET statement_timeout = '30s';
ALTER ROLE trustvault_app SET idle_in_transaction_session_timeout = '60s';
ALTER ROLE trustvault_audit_reader SET default_transaction_read_only = on;

-- The database is owned by the owner role, and nobody else can connect by default.
CREATE DATABASE trustvault OWNER trustvault_owner;
REVOKE ALL ON DATABASE trustvault FROM PUBLIC;
GRANT CONNECT ON DATABASE trustvault TO trustvault_app, trustvault_audit_reader;

-- Schema-level permissions (must be done while connected to the new database).
\connect trustvault
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO trustvault_app, trustvault_audit_reader;
GRANT USAGE, CREATE ON SCHEMA public TO trustvault_owner;
