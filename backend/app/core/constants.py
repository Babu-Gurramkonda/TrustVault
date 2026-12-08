"""Fixed values shared by several parts of the backend.

Keeping them in one file means a number like the "genesis hash" can never
be typed differently in two places.
"""

# The "previous hash" of the very first audit entry (seq = 1).
# 64 zeros = the length of a SHA-256 hash written in hex.
GENESIS_PREV_HASH = "0" * 64

# Lock numbers for PostgreSQL "advisory locks" (named locks that are not tied to a table row).
# Only one transaction at a time can hold a given lock number.
AUDIT_CHAIN_LOCK_KEY = 7_300_001      # serializes appends to the audit chain
FIRST_ADMIN_LOCK_KEY = 7_300_002      # stops two first-admin setups running at once

# Names of the PostgreSQL roles (created by db_setup/roles.sql).
APP_DB_ROLE = "trustvault_app"
OWNER_DB_ROLE = "trustvault_owner"
AUDIT_READER_DB_ROLE = "trustvault_audit_reader"

# Allowed values stored in the database (mirrored by CHECK constraints).
ROLE_USER = "user"
ROLE_ADMIN = "admin"
PERMISSION_VIEW = "VIEW"
PERMISSION_DOWNLOAD = "DOWNLOAD"
ALLOWED_UPLOAD_CONTENT_TYPES = ("application/pdf", "image/png", "image/jpeg")
