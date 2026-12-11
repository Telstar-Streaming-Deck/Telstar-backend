import asyncio
import smtplib
import uuid
from email.message import EmailMessage
from email.utils import formataddr
from typing import Annotated, Literal

from fastapi import Depends

from telstar_backend.core.config import settings

OtpPurpose = Literal["verify_email", "password_reset"]

_RETRY_DELAYS_SECONDS = (0.2, 0.5)


class EmailDeliveryError(Exception):
    """Raised when an email cannot be delivered via SMTP."""


def _is_transient_smtp_error(exc: Exception) -> bool:
    if isinstance(exc, smtplib.SMTPResponseException):
        return 400 <= exc.smtp_code < 500
    return isinstance(exc, (smtplib.SMTPServerDisconnected, TimeoutError, OSError))


def _send_smtp_sync(message: EmailMessage) -> None:
    if not settings.SMTP_HOST:
        raise EmailDeliveryError("SMTP_HOST is not configured.")
    if not settings.SMTP_FROM_EMAIL:
        raise EmailDeliveryError("SMTP_FROM_EMAIL is not configured.")
    if settings.SMTP_USERNAME and not settings.SMTP_PASSWORD:
        raise EmailDeliveryError("SMTP_PASSWORD is not configured.")

    if settings.SMTP_USE_SSL:
        with smtplib.SMTP_SSL(
            settings.SMTP_HOST,
            settings.SMTP_PORT,
            timeout=settings.SMTP_TIMEOUT_SECONDS,
        ) as client:
            if settings.SMTP_USERNAME:
                client.login(settings.SMTP_USERNAME, settings.SMTP_PASSWORD)
            client.send_message(message)
        return

    with smtplib.SMTP(
        settings.SMTP_HOST,
        settings.SMTP_PORT,
        timeout=settings.SMTP_TIMEOUT_SECONDS,
    ) as client:
        if settings.SMTP_USE_TLS:
            client.starttls()
        if settings.SMTP_USERNAME:
            client.login(settings.SMTP_USERNAME, settings.SMTP_PASSWORD)
        client.send_message(message)


class EmailService:
    """Async wrapper around SMTP email delivery (configured for Resend SMTP)."""

    async def send_email(
        self,
        *,
        to_email: str,
        subject: str,
        body: str,
        idempotency_key: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        """Send a plain-text email asynchronously with transient-error backoff retries."""
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = formataddr((settings.SMTP_FROM_NAME, settings.SMTP_FROM_EMAIL))
        msg["To"] = to_email
        if idempotency_key:
            msg["Resend-Idempotency-Key"] = idempotency_key
        if headers:
            for header_name, header_value in headers.items():
                msg[header_name] = header_value
        msg.set_content(body)

        max_attempts = len(_RETRY_DELAYS_SECONDS) + 1
        for attempt in range(max_attempts):
            try:
                await asyncio.to_thread(_send_smtp_sync, msg)
                return
            except EmailDeliveryError:
                raise
            except (smtplib.SMTPException, OSError) as exc:
                if attempt < len(_RETRY_DELAYS_SECONDS) and _is_transient_smtp_error(exc):
                    await asyncio.sleep(_RETRY_DELAYS_SECONDS[attempt])
                    continue
                raise EmailDeliveryError(f"Failed to send email via SMTP: {exc}") from exc

    async def send_otp_email(
        self,
        *,
        to_email: str,
        otp: str,
        purpose: OtpPurpose,
        idempotency_key: str | None = None,
    ) -> None:
        """Send a 6-digit verification or password-reset OTP email."""
        ttl_minutes = max(1, settings.OTP_TTL_SECONDS // 60)
        if purpose == "verify_email":
            subject = f"{settings.APP_NAME}: Verify your email"
            action = "verify your email address"
        else:
            subject = f"{settings.APP_NAME}: Reset your password"
            action = "reset your password"

        body = (
            f"Your one-time verification code to {action} is:\n\n"
            f"    {otp}\n\n"
            f"This code expires in {ttl_minutes} minutes. "
            "If you did not request this, you can safely ignore this email.\n"
        )
        attempt_ref = str(uuid.uuid4())
        await self.send_email(
            to_email=to_email,
            subject=subject,
            body=body,
            idempotency_key=idempotency_key or f"otp-{purpose}-{attempt_ref}",
            headers={"X-Entity-Ref-ID": attempt_ref},
        )


email_service = EmailService()


async def get_email_service() -> EmailService:
    """Return the shared EmailService instance."""
    return email_service


EmailSender = Annotated[EmailService, Depends(get_email_service)]
