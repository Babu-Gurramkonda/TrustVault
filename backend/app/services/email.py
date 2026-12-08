"""SMTP email delivery service for TrustVault password reset links."""
from __future__ import annotations

import html
import logging
import smtplib
import ssl
from email.message import EmailMessage
from typing import Protocol

from app.core.config import Settings

logger = logging.getLogger(__name__)


class EmailConfigurationError(RuntimeError):
    """Raised when SMTP settings are missing."""


class EmailDeliveryError(RuntimeError):
    """Raised when the SMTP server rejects or fails to send an email."""


class EmailSender(Protocol):
    def send_password_reset_email(
        self,
        *,
        to_email: str,
        full_name: str,
        reset_url: str,
        expires_minutes: int,
    ) -> None: ...


class UnconfiguredEmailSender:
    def send_password_reset_email(
        self,
        *,
        to_email: str,
        full_name: str,
        reset_url: str,
        expires_minutes: int,
    ) -> None:
        raise EmailConfigurationError(
            "SMTP email delivery is not configured. Set SMTP_HOST and sender credentials in .env."
        )


class SmtpEmailSender:
    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    def send_password_reset_email(
        self,
        *,
        to_email: str,
        full_name: str,
        reset_url: str,
        expires_minutes: int,
    ) -> None:
        host = (self._settings.smtp_host or "").strip()
        from_email = (self._settings.smtp_from_email or self._settings.smtp_username or "").strip()
        if not host or not from_email:
            raise EmailConfigurationError("SMTP_HOST and SMTP_FROM_EMAIL are required.")

        greeting_name = full_name.strip() or "there"
        msg = EmailMessage()
        msg["Subject"] = "Reset your TrustVault password"
        msg["From"] = from_email
        msg["To"] = to_email

        text_body = (
            f"Hi {greeting_name},\n\n"
            "We received a request to reset your TrustVault password.\n"
            f"Use the link below within {expires_minutes} minutes to choose a new password:\n\n"
            f"{reset_url}\n\n"
            "Completing this reset will revoke all active sessions and clear any temporary login lockout.\n"
            "If you did not request a password reset, you can safely ignore this email.\n"
        )
        safe_name = html.escape(greeting_name)
        safe_url = html.escape(reset_url, quote=True)
        html_body = (
            "<html><body style=\"font-family: Arial, sans-serif; color: #1e293b; line-height: 1.5;\">"
            f"<p>Hi {safe_name},</p>"
            "<p>We received a request to reset your <strong>TrustVault</strong> password.</p>"
            f"<p>Click the button below within <strong>{expires_minutes} minutes</strong> to choose a new password:</p>"
            f"<p><a href=\"{safe_url}\" style=\"display:inline-block;padding:10px 18px;background:#0f172a;"
            "color:#ffffff;text-decoration:none;border-radius:6px;font-weight:600;\">Reset Password</a></p>"
            f"<p style=\"font-size:12px;color:#475569;word-break:break-all;\">Or copy this link: {safe_url}</p>"
            "<p style=\"font-size:13px;color:#475569;\">"
            "Completing this reset revokes all active sessions and clears any temporary login lockout. "
            "If you did not request a password reset, you can safely ignore this email.</p>"
            "</body></html>"
        )

        msg.set_content(text_body)
        msg.add_alternative(html_body, subtype="html")

        username = (self._settings.smtp_username or "").strip()
        password = self._settings.smtp_password.get_secret_value() if self._settings.smtp_password else ""
        tls_context = ssl.create_default_context()

        try:
            if self._settings.smtp_use_ssl:
                with smtplib.SMTP_SSL(
                    host, self._settings.smtp_port, timeout=10, context=tls_context
                ) as client:
                    if username:
                        client.login(username, password)
                    client.send_message(msg)
            else:
                with smtplib.SMTP(host, self._settings.smtp_port, timeout=10) as client:
                    client.ehlo()
                    if self._settings.smtp_use_tls:
                        client.starttls(context=tls_context)
                        client.ehlo()
                    if username:
                        client.login(username, password)
                    client.send_message(msg)
        except Exception as exc:  # noqa: BLE001
            logger.warning("SMTP delivery failed (%s): %s", exc.__class__.__name__, exc)
            raise EmailDeliveryError(f"SMTP delivery failed: {exc.__class__.__name__}") from exc


def build_email_sender(settings: Settings) -> EmailSender:
    if settings.smtp_host and settings.smtp_host.strip():
        return SmtpEmailSender(settings)
    return UnconfiguredEmailSender()
