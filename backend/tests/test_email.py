from __future__ import annotations

import json
import logging
from unittest.mock import patch

import httpx
import pytest

from app.core.config import Settings
from app.services.email import (
    RESEND_API_URL,
    EmailConfigurationError,
    EmailDeliveryError,
    ResendEmailSender,
    SmtpEmailSender,
    UnconfiguredEmailSender,
    build_email_sender,
)

KEY_A = "a" * 40
KEY_B = "b" * 40
KEY_C = "c" * 40


def _make_settings(**overrides) -> Settings:
    values = {
        "app_database_url": "postgresql+psycopg://trustvault_app:pw@localhost:5432/trustvault",
        "audit_hmac_key": KEY_A,
        "audit_pii_key": KEY_B,
        "audit_checkpoint_key": KEY_C,
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)


def test_build_email_sender_selects_provider():
    assert isinstance(build_email_sender(_make_settings()), UnconfiguredEmailSender)
    assert isinstance(
        build_email_sender(
            _make_settings(smtp_host="smtp.example.com", smtp_from_email="noreply@example.com")
        ),
        SmtpEmailSender,
    )
    # When EMAIL_PROVIDER=resend, ResendEmailSender is selected even if SMTP_HOST is also present.
    assert isinstance(
        build_email_sender(
            _make_settings(
                email_provider="resend",
                resend_api_key="re_fake_test_key",
                smtp_from_email="onboarding@resend.dev",
                smtp_host="smtp.example.com",
            )
        ),
        ResendEmailSender,
    )

    partial = _make_settings(
        email_provider="resend",
        resend_api_key="re_fake_test_key",
        smtp_from_email="onboarding@resend.dev",
    ).model_copy(update={"resend_api_key": None})
    assert isinstance(build_email_sender(partial), UnconfiguredEmailSender)


def test_resend_email_sender_posts_expected_https_payload():
    captured: list[tuple[httpx.Request, dict]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append((request, json.loads(request.content.decode("utf-8"))))
        return httpx.Response(200, json={"id": "email_123456"})

    real_client = httpx.Client
    settings = _make_settings(
        email_provider="resend",
        resend_api_key="re_secret_token_value",
        smtp_from_email="onboarding@resend.dev",
    )
    sender = ResendEmailSender(settings)

    with (
        patch(
            "app.services.email.httpx.Client",
            side_effect=lambda **kw: real_client(transport=httpx.MockTransport(handler), **kw),
        ),
        patch("app.services.email.smtplib.SMTP") as mock_smtp,
        patch("app.services.email.smtplib.SMTP_SSL") as mock_smtp_ssl,
    ):
        sender.send_password_reset_email(
            to_email="user@example.com",
            full_name="Alice <Admin>",
            reset_url="https://vault.example.com/reset-password?token=raw-secret-reset-token",
            expires_minutes=30,
        )

    mock_smtp.assert_not_called()
    mock_smtp_ssl.assert_not_called()
    assert len(captured) == 1
    req, body = captured[0]
    assert req.method == "POST"
    assert str(req.url) == RESEND_API_URL
    assert req.headers["authorization"] == "Bearer re_secret_token_value"
    assert req.headers["content-type"] == "application/json"
    assert req.headers["user-agent"] == "TrustVault/1.0"
    assert body["from"] == "TrustVault <onboarding@resend.dev>"
    assert body["to"] == ["user@example.com"]
    assert body["subject"] == "Reset your TrustVault password"
    assert "https://vault.example.com/reset-password?token=raw-secret-reset-token" in body["text"]
    assert "Alice &lt;Admin&gt;" in body["html"]
    assert "30 minutes" in body["html"]


def test_resend_email_sender_handles_http_error_status_without_leaking_secrets(caplog):
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"statusCode": 401, "name": "validation_error", "message": "Invalid key"})

    real_client = httpx.Client
    settings = _make_settings(
        email_provider="resend",
        resend_api_key="re_super_secret_do_not_log",
        smtp_from_email="onboarding@resend.dev",
    )
    sender = ResendEmailSender(settings)

    with (
        caplog.at_level(logging.WARNING),
        patch(
            "app.services.email.httpx.Client",
            side_effect=lambda **kw: real_client(transport=httpx.MockTransport(handler), **kw),
        ),
    ):
        with pytest.raises(EmailDeliveryError, match="status 401"):
            sender.send_password_reset_email(
                to_email="user@example.com",
                full_name="Alice",
                reset_url="https://vault.example.com/reset-password?token=secret-reset-token-123",
                expires_minutes=30,
            )

    logs = caplog.text
    assert "re_super_secret_do_not_log" not in logs
    assert "secret-reset-token-123" not in logs
    assert "401" in logs


def test_resend_email_sender_handles_network_timeout_without_leaking_secrets(caplog):
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("timed out", request=request)

    real_client = httpx.Client
    settings = _make_settings(
        email_provider="resend",
        resend_api_key="re_super_secret_do_not_log",
        smtp_from_email="onboarding@resend.dev",
    )
    sender = ResendEmailSender(settings)

    with (
        caplog.at_level(logging.WARNING),
        patch(
            "app.services.email.httpx.Client",
            side_effect=lambda **kw: real_client(transport=httpx.MockTransport(handler), **kw),
        ),
    ):
        with pytest.raises(EmailDeliveryError, match="ConnectTimeout"):
            sender.send_password_reset_email(
                to_email="user@example.com",
                full_name="Alice",
                reset_url="https://vault.example.com/reset-password?token=secret-reset-token-123",
                expires_minutes=30,
            )

    logs = caplog.text
    assert "re_super_secret_do_not_log" not in logs
    assert "secret-reset-token-123" not in logs


def test_resend_email_sender_requires_api_key_and_sender():
    incomplete = _make_settings(
        email_provider="resend",
        resend_api_key="re_key",
        smtp_from_email="onboarding@resend.dev",
    ).model_copy(update={"resend_api_key": None})

    with pytest.raises(EmailConfigurationError):
        ResendEmailSender(incomplete).send_password_reset_email(
            to_email="user@example.com",
            full_name="Alice",
            reset_url="https://vault.example.com/reset-password?token=tok",
            expires_minutes=30,
        )
