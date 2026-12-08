"""Alembic environment: how migrations connect to the database.

Migrations connect as the OWNER role using MIGRATION_DATABASE_URL (from the environment or
the file .env.migration). The running web app never reads this variable.
"""
from alembic import context
from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import create_engine, text

from app.core.constants import APP_DB_ROLE

MIGRATION_DB_ROLE = "trustvault_owner"
from app.models import Base


class MigrationSettings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env.migration", env_file_encoding="utf-8", extra="ignore")
    migration_database_url: SecretStr


config = context.config
target_metadata = Base.metadata


def run_migrations_online() -> None:
    url = MigrationSettings().migration_database_url.get_secret_value()
    engine = create_engine(url, future=True)
    with engine.connect() as connection:
        current_user = connection.execute(text("SELECT current_user")).scalar_one()
        if current_user != MIGRATION_DB_ROLE:
            raise RuntimeError(
                f"Refusing to run migrations as '{current_user}'. "
                f"MIGRATION_DATABASE_URL must connect exactly as '{MIGRATION_DB_ROLE}'."
            )
        # The query above silently started a transaction. End it, so that Alembic's own
        # transaction (below) is the one that gets committed. Without this line the
        # migration would run and then be rolled back.
        connection.commit()
        context.configure(connection=connection, target_metadata=target_metadata)
        with context.begin_transaction():
            context.run_migrations()
    engine.dispose()


if context.is_offline_mode():
    raise RuntimeError("Offline (--sql) mode is not supported: migrations need a live database.")
run_migrations_online()
