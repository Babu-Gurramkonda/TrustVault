"""Settings tests. These need no database."""
import pytest
from pydantic import ValidationError

from app.core.config import Settings

KEY_A = "a" * 40
KEY_B = "b" * 40
KEY_C = "c" * 40


def make_settings(**overrides) -> Settings:
    values = dict(
        app_database_url="postgresql+psycopg://trustvault_app:pw@localhost:5432/trustvault",
        audit_hmac_key=KEY_A,
        audit_pii_key=KEY_B,
        audit_checkpoint_key=KEY_C,
    )
    values.update(overrides)
    return Settings(_env_file=None, **values)


def test_valid_settings_load_with_safe_defaults():
    s = make_settings()
    assert s.environment == "development"
    assert s.preview_max_pages == 50
    assert s.max_upload_bytes == 25 * 1024 * 1024
    assert s.cookie_secure is True
    assert s.session_idle_timeout_minutes == 15


def test_secrets_are_not_printed():
    s = make_settings()
    text = repr(s) + str(s)
    assert KEY_A not in text and "trustvault_app:pw" not in text


@pytest.mark.parametrize("field", ["audit_hmac_key", "audit_pii_key", "audit_checkpoint_key"])
def test_short_secret_is_rejected(field):
    with pytest.raises(ValidationError):
        make_settings(**{field: "short"})


def test_placeholder_secret_is_rejected():
    with pytest.raises(ValidationError):
        make_settings(audit_hmac_key="CHANGE_ME_" + "x" * 40)


def test_the_three_keys_must_be_different():
    with pytest.raises(ValidationError):
        make_settings(audit_pii_key=KEY_A)


def test_database_url_must_use_psycopg_driver():
    with pytest.raises(ValidationError):
        make_settings(app_database_url="postgresql://u:p@localhost/db")


def test_missing_database_url_is_rejected():
    with pytest.raises(ValidationError):
        Settings(_env_file=None, audit_hmac_key=KEY_A, audit_pii_key=KEY_B, audit_checkpoint_key=KEY_C)


@pytest.mark.parametrize("bad_path", ["uploads", "./uploads", "/var/lib/../etc", "C:relative"])
def test_relative_or_traversal_storage_path_is_rejected(bad_path):
    with pytest.raises(ValidationError):
        make_settings(originals_dir=bad_path)


def test_windows_or_posix_absolute_storage_paths_work():
    s = make_settings(
        originals_dir="/var/lib/trustvault/originals",
        previews_dir="D:\\TrustVault\\data\\previews" if __import__("os").name == "nt" else "/var/lib/trustvault/previews",
    )
    assert s.originals_dir == "/var/lib/trustvault/originals"


def test_originals_and_previews_must_differ():
    with pytest.raises(ValidationError):
        make_settings(originals_dir="/data/x", previews_dir="/data/x")


def test_insecure_cookie_is_rejected_in_production():
    with pytest.raises(ValidationError):
        make_settings(environment="production", cookie_secure=False)
    assert make_settings(environment="development", cookie_secure=False).cookie_secure is False


def test_out_of_range_limits_are_rejected():
    with pytest.raises(ValidationError):
        make_settings(preview_max_pages=0)
    with pytest.raises(ValidationError):
        make_settings(render_memory_limit_mb=1)


def test_r2_storage_requires_credentials():
    with pytest.raises(ValidationError):
        make_settings(storage_backend="r2")
    s = make_settings(
        storage_backend="r2",
        r2_endpoint_url="https://example.r2.cloudflarestorage.com",
        r2_bucket_name="trustvault-private",
        r2_access_key_id="access-key",
        r2_secret_access_key="secret-key",
    )
    assert s.storage_backend == "r2"
    assert "secret-key" not in (repr(s) + str(s))


def test_smtp_and_app_base_url_validation():
    with pytest.raises(ValidationError):
        make_settings(smtp_use_tls=True, smtp_use_ssl=True)
    with pytest.raises(ValidationError):
        make_settings(smtp_host="smtp.example.com")
    with pytest.raises(ValidationError):
        make_settings(smtp_host="smtp.example.com", smtp_from_email="no-reply@example.com", smtp_username="user")
    with pytest.raises(ValidationError):
        make_settings(app_base_url="ftp://invalid.example.com")

    s = make_settings(
        app_base_url="https://vault.example.com/",
        smtp_host="smtp.example.com",
        smtp_from_email="no-reply@example.com",
        smtp_username="mailer",
        smtp_password="smtp-secret-password",
    )
    assert s.app_base_url == "https://vault.example.com"
    assert "smtp-secret-password" not in (repr(s) + str(s))

    with pytest.raises(ValidationError):
        make_settings(
            environment="production",
            cookie_secure=True,
            smtp_host="smtp.example.com",
            smtp_from_email="no-reply@example.com",
        )
    prod_s = make_settings(
        environment="production",
        cookie_secure=True,
        app_base_url="https://vault.example.com",
        smtp_host="smtp.example.com",
        smtp_from_email="no-reply@example.com",
    )
    assert prod_s.app_base_url == "https://vault.example.com"


def test_brevo_email_provider_configuration_validation():
    with pytest.raises(ValidationError):
        make_settings(email_provider="invalid_provider")

    # Missing BREVO_API_KEY
    with pytest.raises(ValidationError):
        make_settings(email_provider="brevo")

    # Empty BREVO_SENDER_EMAIL is rejected
    with pytest.raises(ValidationError):
        make_settings(
            email_provider="brevo",
            brevo_api_key="xkeysib-test-secret-value",
            brevo_sender_email="   ",
        )

    # Production requires APP_BASE_URL when EMAIL_PROVIDER=brevo
    with pytest.raises(ValidationError):
        make_settings(
            environment="production",
            cookie_secure=True,
            email_provider="brevo",
            brevo_api_key="xkeysib-test-secret-value",
        )

    # Valid Brevo config defaults sender to TrustVault / babugurramkonda78@gmail.com and redacts BREVO_API_KEY
    brevo_s = make_settings(
        environment="production",
        cookie_secure=True,
        email_provider="BREVO",
        brevo_api_key="xkeysib-test-secret-value",
        app_base_url="https://vault.example.com/",
    )
    assert brevo_s.email_provider == "brevo"
    assert brevo_s.brevo_sender_name == "TrustVault"
    assert brevo_s.brevo_sender_email == "babugurramkonda78@gmail.com"
    assert brevo_s.app_base_url == "https://vault.example.com"
    assert "xkeysib-test-secret-value" not in (repr(brevo_s) + str(brevo_s))
