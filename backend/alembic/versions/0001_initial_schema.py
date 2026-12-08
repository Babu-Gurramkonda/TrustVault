"""initial schema: tables, least-privilege grants, append-only audit trigger

Revision ID: 0001
Revises:
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '0001'
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Fail early with a clear message if db_setup/roles.sql was not run first.
    op.execute(
        """
        DO $$
        BEGIN
            IF (SELECT count(*) FROM pg_roles
                WHERE rolname IN ('trustvault_app', 'trustvault_audit_reader')) <> 2 THEN
                RAISE EXCEPTION 'Roles are missing. Run db_setup/roles.sql first.';
            END IF;
        END
        $$
        """
    )

    op.create_table('users',
    sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
    sa.Column('email', sa.String(length=320), nullable=False),
    sa.Column('password_hash', sa.String(length=255), nullable=False),
    sa.Column('role', sa.String(length=16), server_default=sa.text("'user'"), nullable=False),
    sa.Column('is_active', sa.Boolean(), server_default=sa.text('true'), nullable=False),
    sa.Column('failed_login_count', sa.Integer(), server_default=sa.text('0'), nullable=False),
    sa.Column('locked_until', sa.DateTime(timezone=True), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.CheckConstraint("role IN ('user', 'admin')", name=op.f('ck_users_role_valid')),
    sa.CheckConstraint('email = lower(email)', name=op.f('ck_users_email_lowercase')),
    sa.CheckConstraint('failed_login_count >= 0', name=op.f('ck_users_failed_login_count_not_negative')),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_users')),
    sa.UniqueConstraint('email', name=op.f('uq_users_email'))
    )
    op.create_table('audit_logs',
    sa.Column('seq', sa.BigInteger(), autoincrement=False, nullable=False),
    sa.Column('occurred_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('request_id', sa.UUID(), nullable=True),
    sa.Column('actor_user_id', sa.UUID(), nullable=True),
    sa.Column('actor_role', sa.String(length=16), nullable=True),
    sa.Column('action', sa.String(length=64), nullable=False),
    sa.Column('resource_type', sa.String(length=32), nullable=True),
    sa.Column('resource_id', sa.UUID(), nullable=True),
    sa.Column('outcome', sa.String(length=16), nullable=False),
    sa.Column('reason_code', sa.String(length=64), nullable=True),
    sa.Column('ip_address', sa.String(length=45), nullable=True),
    sa.Column('attempted_identifier_hmac', sa.String(length=64), nullable=True),
    sa.Column('details', sa.Text(), nullable=True),
    sa.Column('prev_hash', sa.String(length=64), nullable=False),
    sa.Column('entry_hash', sa.String(length=64), nullable=False),
    sa.CheckConstraint("(seq = 1) = (prev_hash = repeat('0', 64))", name=op.f('ck_audit_logs_genesis_rule')),
    sa.CheckConstraint("actor_role IS NULL OR actor_role IN ('user', 'admin', 'system')", name=op.f('ck_audit_logs_actor_role_valid')),
    sa.CheckConstraint("attempted_identifier_hmac IS NULL OR attempted_identifier_hmac ~ '^[0-9a-f]{64}$'", name=op.f('ck_audit_logs_identifier_hmac_is_hex')),
    sa.CheckConstraint("entry_hash ~ '^[0-9a-f]{64}$'", name=op.f('ck_audit_logs_entry_hash_is_hex')),
    sa.CheckConstraint("outcome IN ('success', 'denied', 'failure')", name=op.f('ck_audit_logs_outcome_valid')),
    sa.CheckConstraint("prev_hash ~ '^[0-9a-f]{64}$'", name=op.f('ck_audit_logs_prev_hash_is_hex')),
    sa.CheckConstraint('seq >= 1', name=op.f('ck_audit_logs_seq_positive')),
    sa.ForeignKeyConstraint(['actor_user_id'], ['users.id'], name=op.f('fk_audit_logs_actor_user_id_users')),
    sa.PrimaryKeyConstraint('seq', name=op.f('pk_audit_logs')),
    sa.UniqueConstraint('entry_hash', name=op.f('uq_audit_logs_entry_hash')),
    sa.UniqueConstraint('prev_hash', name=op.f('uq_audit_logs_prev_hash')),
    sa.UniqueConstraint('request_id', name=op.f('uq_audit_logs_request_id'))
    )
    op.create_index(op.f('ix_audit_logs_actor_user_id'), 'audit_logs', ['actor_user_id'], unique=False)
    op.create_index(op.f('ix_audit_logs_resource_id'), 'audit_logs', ['resource_id'], unique=False)
    op.create_table('documents',
    sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
    sa.Column('owner_id', sa.UUID(), nullable=False),
    sa.Column('original_filename', sa.String(length=255), nullable=False),
    sa.Column('storage_key', sa.String(length=64), nullable=False),
    sa.Column('content_type', sa.String(length=100), nullable=False),
    sa.Column('size_bytes', sa.BigInteger(), nullable=False),
    sa.Column('sha256', sa.String(length=64), nullable=False),
    sa.Column('preview_status', sa.String(length=16), server_default=sa.text("'pending'"), nullable=False),
    sa.Column('page_count', sa.Integer(), nullable=True),
    sa.Column('deleted_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.CheckConstraint("content_type IN ('application/pdf', 'image/png', 'image/jpeg')", name=op.f('ck_documents_content_type_allowed')),
    sa.CheckConstraint("preview_status <> 'ready' OR page_count IS NOT NULL", name=op.f('ck_documents_ready_needs_page_count')),
    sa.CheckConstraint("preview_status IN ('pending', 'ready', 'failed')", name=op.f('ck_documents_preview_status_valid')),
    sa.CheckConstraint("sha256 ~ '^[0-9a-f]{64}$'", name=op.f('ck_documents_sha256_is_hex')),
    sa.CheckConstraint('page_count IS NULL OR page_count > 0', name=op.f('ck_documents_page_count_positive')),
    sa.CheckConstraint('size_bytes > 0', name=op.f('ck_documents_size_positive')),
    sa.ForeignKeyConstraint(['owner_id'], ['users.id'], name=op.f('fk_documents_owner_id_users')),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_documents')),
    sa.UniqueConstraint('storage_key', name=op.f('uq_documents_storage_key'))
    )
    op.create_index(op.f('ix_documents_owner_id'), 'documents', ['owner_id'], unique=False)
    op.create_table('sessions',
    sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
    sa.Column('user_id', sa.UUID(), nullable=False),
    sa.Column('token_hash', sa.String(length=64), nullable=False),
    sa.Column('csrf_token_hash', sa.String(length=64), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('last_seen_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('ip_address', sa.String(length=45), nullable=True),
    sa.Column('user_agent', sa.String(length=512), nullable=True),
    sa.CheckConstraint("csrf_token_hash ~ '^[0-9a-f]{64}$'", name=op.f('ck_sessions_csrf_token_hash_is_sha256_hex')),
    sa.CheckConstraint("token_hash ~ '^[0-9a-f]{64}$'", name=op.f('ck_sessions_token_hash_is_sha256_hex')),
    sa.CheckConstraint('expires_at > created_at', name=op.f('ck_sessions_expires_after_creation')),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], name=op.f('fk_sessions_user_id_users')),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_sessions')),
    sa.UniqueConstraint('token_hash', name=op.f('uq_sessions_token_hash'))
    )
    op.create_index(op.f('ix_sessions_user_id'), 'sessions', ['user_id'], unique=False)
    op.create_table('document_previews',
    sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
    sa.Column('document_id', sa.UUID(), nullable=False),
    sa.Column('page_number', sa.Integer(), nullable=False),
    sa.Column('storage_key', sa.String(length=64), nullable=False),
    sa.Column('width', sa.Integer(), nullable=False),
    sa.Column('height', sa.Integer(), nullable=False),
    sa.CheckConstraint('page_number >= 1', name=op.f('ck_document_previews_page_number_positive')),
    sa.CheckConstraint('width > 0 AND height > 0', name=op.f('ck_document_previews_dimensions_positive')),
    sa.ForeignKeyConstraint(['document_id'], ['documents.id'], name=op.f('fk_document_previews_document_id_documents')),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_document_previews')),
    sa.UniqueConstraint('document_id', 'page_number', name='uq_document_previews_document_page'),
    sa.UniqueConstraint('storage_key', name=op.f('uq_document_previews_storage_key'))
    )
    op.create_index(op.f('ix_document_previews_document_id'), 'document_previews', ['document_id'], unique=False)
    op.create_table('document_shares',
    sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
    sa.Column('document_id', sa.UUID(), nullable=False),
    sa.Column('shared_with_user_id', sa.UUID(), nullable=False),
    sa.Column('permission', sa.String(length=16), nullable=False),
    sa.Column('granted_by', sa.UUID(), nullable=False),
    sa.Column('granted_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('revoked_by', sa.UUID(), nullable=True),
    sa.CheckConstraint("permission IN ('VIEW', 'DOWNLOAD')", name=op.f('ck_document_shares_permission_valid')),
    sa.CheckConstraint('(revoked_at IS NULL) = (revoked_by IS NULL)', name=op.f('ck_document_shares_revoked_fields_together')),
    sa.CheckConstraint('expires_at IS NULL OR expires_at > granted_at', name=op.f('ck_document_shares_expiry_after_grant')),
    sa.ForeignKeyConstraint(['document_id'], ['documents.id'], name=op.f('fk_document_shares_document_id_documents')),
    sa.ForeignKeyConstraint(['granted_by'], ['users.id'], name=op.f('fk_document_shares_granted_by_users')),
    sa.ForeignKeyConstraint(['revoked_by'], ['users.id'], name=op.f('fk_document_shares_revoked_by_users')),
    sa.ForeignKeyConstraint(['shared_with_user_id'], ['users.id'], name=op.f('fk_document_shares_shared_with_user_id_users')),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_document_shares'))
    )
    op.create_index(op.f('ix_document_shares_document_id'), 'document_shares', ['document_id'], unique=False)
    op.create_index(op.f('ix_document_shares_shared_with_user_id'), 'document_shares', ['shared_with_user_id'], unique=False)
    op.create_index('uq_document_shares_one_active', 'document_shares', ['document_id', 'shared_with_user_id'], unique=True, postgresql_where=sa.text('revoked_at IS NULL'))

    # ------------------------------------------------------------------
    # Least-privilege grants for the application role (trustvault_app).
    # Anything not listed here is DENIED. Notes:
    #   * users.role is never granted: the app can neither set nor change it.
    #   * Nothing can be DELETEd by the app (documents/shares are soft-deleted or revoked).
    #   * audit_logs: INSERT and SELECT only.
    # ------------------------------------------------------------------
    op.execute("REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC")

    op.execute("GRANT SELECT ON users TO trustvault_app")
    # locked_until is included because the ORM always sends it (as NULL) when inserting a user.
    op.execute("GRANT INSERT (email, password_hash, locked_until) ON users TO trustvault_app")
    op.execute(
        "GRANT UPDATE (password_hash, is_active, failed_login_count, locked_until) ON users TO trustvault_app"
    )

    op.execute("GRANT SELECT, INSERT ON sessions TO trustvault_app")
    op.execute("GRANT UPDATE (last_seen_at, revoked_at) ON sessions TO trustvault_app")

    op.execute("GRANT SELECT, INSERT ON documents TO trustvault_app")
    op.execute("GRANT UPDATE (preview_status, page_count, deleted_at) ON documents TO trustvault_app")

    op.execute("GRANT SELECT, INSERT ON document_previews TO trustvault_app")

    op.execute("GRANT SELECT, INSERT ON document_shares TO trustvault_app")
    op.execute("GRANT UPDATE (revoked_at, revoked_by) ON document_shares TO trustvault_app")

    op.execute("GRANT SELECT, INSERT ON audit_logs TO trustvault_app")
    op.execute("GRANT SELECT ON audit_logs TO trustvault_audit_reader")

    # ------------------------------------------------------------------
    # Second wall for the audit log: a trigger that rejects UPDATE, DELETE and TRUNCATE
    # for EVERY role (even the owner). The app role also lacks these rights (first wall).
    # ------------------------------------------------------------------
    op.execute(
        """
        CREATE FUNCTION audit_logs_block_changes() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'audit_logs is append-only: % is not allowed', TG_OP
                USING ERRCODE = 'insufficient_privilege';
        END
        $$
        """
    )
    op.execute(
        """
        CREATE TRIGGER audit_logs_no_update_delete
            BEFORE UPDATE OR DELETE ON audit_logs
            FOR EACH ROW EXECUTE FUNCTION audit_logs_block_changes()
        """
    )
    op.execute(
        """
        CREATE TRIGGER audit_logs_no_truncate
            BEFORE TRUNCATE ON audit_logs
            FOR EACH STATEMENT EXECUTE FUNCTION audit_logs_block_changes()
        """
    )


def downgrade() -> None:
    op.drop_index('uq_document_shares_one_active', table_name='document_shares', postgresql_where=sa.text('revoked_at IS NULL'))
    op.drop_index(op.f('ix_document_shares_shared_with_user_id'), table_name='document_shares')
    op.drop_index(op.f('ix_document_shares_document_id'), table_name='document_shares')
    op.drop_table('document_shares')
    op.drop_index(op.f('ix_document_previews_document_id'), table_name='document_previews')
    op.drop_table('document_previews')
    op.drop_index(op.f('ix_sessions_user_id'), table_name='sessions')
    op.drop_table('sessions')
    op.drop_index(op.f('ix_documents_owner_id'), table_name='documents')
    op.drop_table('documents')
    op.drop_index(op.f('ix_audit_logs_resource_id'), table_name='audit_logs')
    op.drop_index(op.f('ix_audit_logs_actor_user_id'), table_name='audit_logs')
    op.drop_table('audit_logs')
    op.drop_table('users')
    op.execute("DROP FUNCTION IF EXISTS audit_logs_block_changes()")
