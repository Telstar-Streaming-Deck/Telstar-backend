import asyncio
import smtplib
from email.message import EmailMessage

import pytest

from telstar_backend.core.config import settings
from telstar_backend.core.email import EmailDeliveryError, EmailService


def test_resend_smtp_defaults_and_missing_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    assert settings.SMTP_HOST == "smtp.resend.com"
    assert settings.SMTP_PORT == 587
    assert settings.SMTP_USERNAME == "resend"
    assert type(settings).model_fields["SMTP_FROM_EMAIL"].default == ""
    assert settings.SMTP_USE_TLS is True
    assert settings.SMTP_USE_SSL is False

    monkeypatch.setattr(settings, "SMTP_FROM_EMAIL", "")
    service = EmailService()
    with pytest.raises(EmailDeliveryError, match="SMTP_FROM_EMAIL"):
        asyncio.run(
            service.send_otp_email(
                to_email="user@example.com",
                otp="123456",
                purpose="verify_email",
            )
        )

    monkeypatch.setattr(settings, "SMTP_FROM_EMAIL", "noreply@example.com")
    monkeypatch.setattr(settings, "SMTP_PASSWORD", "")
    service = EmailService()

    with pytest.raises(EmailDeliveryError, match="SMTP_PASSWORD"):
        asyncio.run(
            service.send_otp_email(
                to_email="user@example.com",
                otp="123456",
                purpose="verify_email",
            )
        )


def test_send_otp_email_sets_resend_headers_and_retries_transient_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "SMTP_PASSWORD", "re_test_key")
    monkeypatch.setattr(settings, "SMTP_FROM_EMAIL", "noreply@example.com")
    monkeypatch.setattr("telstar_backend.core.email._RETRY_DELAYS_SECONDS", (0.0, 0.0))

    captured: list[EmailMessage] = []
    attempts = 0

    def fake_send_sync(message: EmailMessage) -> None:
        nonlocal attempts
        attempts += 1
        captured.append(message)
        if attempts == 1:
            raise smtplib.SMTPResponseException(421, b"Service temporarily unavailable")

    monkeypatch.setattr("telstar_backend.core.email._send_smtp_sync", fake_send_sync)

    service = EmailService()
    asyncio.run(
        service.send_otp_email(
            to_email="user@example.com",
            otp="654321",
            purpose="password_reset",
            idempotency_key="otp-password_reset-fixed-key",
        )
    )

    assert attempts == 2
    assert len(captured) == 2
    msg = captured[1]
    assert msg["From"] == "Telstar <noreply@example.com>"
    assert msg["To"] == "user@example.com"
    assert msg["Resend-Idempotency-Key"] == "otp-password_reset-fixed-key"
    assert msg["X-Entity-Ref-ID"] is not None
    assert "654321" in msg.get_content()


def test_send_email_does_not_retry_permanent_5xx_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "SMTP_PASSWORD", "re_bad_key")
    monkeypatch.setattr("telstar_backend.core.email._RETRY_DELAYS_SECONDS", (0.0, 0.0))

    attempts = 0

    def fake_send_sync(_message: EmailMessage) -> None:
        nonlocal attempts
        attempts += 1
        raise smtplib.SMTPAuthenticationError(535, b"Invalid API key")

    monkeypatch.setattr("telstar_backend.core.email._send_smtp_sync", fake_send_sync)

    service = EmailService()
    with pytest.raises(EmailDeliveryError, match="Failed to send email via SMTP"):
        asyncio.run(
            service.send_email(
                to_email="user@example.com",
                subject="Test",
                body="Hello",
            )
        )

    assert attempts == 1
