from fastapi import APIRouter, Response, status

from telstar_backend.auth import service
from telstar_backend.auth.schemas import (
    AccessTokenData,
    LoginRequest,
    OtpSendRequest,
    OtpVerifyData,
    OtpVerifyRequest,
    PasswordChangeRequest,
    PasswordResetRequest,
    RegisterRequest,
    UsernameChangeData,
    UsernameChangeRequest,
    UserPublicData,
)
from telstar_backend.core.config import settings
from telstar_backend.core.csrf import VerifiedRefreshPayload
from telstar_backend.core.database import DbSession
from telstar_backend.core.email import EmailSender
from telstar_backend.core.redis import RedisClient
from telstar_backend.core.responses import SuccessResponse, success_response
from telstar_backend.core.token_version import CurrentUser

router = APIRouter(prefix=settings.AUTH_PREFIX, tags=["auth"])


@router.post(
    "/register",
    status_code=status.HTTP_201_CREATED,
    response_model=SuccessResponse[UserPublicData],
)
async def register(
    payload: RegisterRequest,
    db: DbSession,
    redis: RedisClient,
    email_sender: EmailSender,
) -> SuccessResponse[UserPublicData]:
    """Register a new unverified user and send an email verification OTP."""
    user, otp_sent = await service.register_user(
        email=str(payload.email),
        username=payload.username,
        password=payload.password,
        db=db,
        redis=redis,
        email_service=email_sender,
    )
    message = (
        "Registration successful. Please verify your email using the OTP sent to you."
        if otp_sent
        else "Registration successful, but the verification OTP email could not be sent. "
        "Please request a new OTP."
    )
    return success_response(
        message=message,
        data=UserPublicData(
            id=user.id,
            email=user.email,
            username=user.username,
            is_verified=user.is_verified,
        ),
    )


@router.post(
    "/login",
    response_model=SuccessResponse[AccessTokenData],
)
async def login(
    payload: LoginRequest,
    response: Response,
    db: DbSession,
) -> SuccessResponse[AccessTokenData]:
    """Authenticate by username or email and issue access, refresh cookie, and CSRF token."""
    user = await service.authenticate_user(
        identifier=payload.identifier,
        password=payload.password,
        db=db,
    )
    tokens = service.issue_session_tokens(
        user_id=user.id,
        token_version=user.token_version,
        response=response,
    )
    return success_response(message="Login successful.", data=tokens)


@router.post(
    "/refresh",
    response_model=SuccessResponse[AccessTokenData],
)
async def refresh(
    refresh_payload: VerifiedRefreshPayload,
    response: Response,
    db: DbSession,
) -> SuccessResponse[AccessTokenData]:
    """Rotate refresh/CSRF cookies and issue a new access token."""
    tokens = await service.refresh_session(
        refresh_payload=refresh_payload,
        db=db,
        response=response,
    )
    return success_response(message="Token refreshed successfully.", data=tokens)


@router.post(
    "/logout",
    response_model=SuccessResponse[None],
)
async def logout(
    refresh_payload: VerifiedRefreshPayload,
    response: Response,
    db: DbSession,
    redis: RedisClient,
) -> SuccessResponse[None]:
    """Revoke all active user tokens via token versioning and clear auth cookies."""
    await service.logout_user(
        refresh_payload=refresh_payload,
        db=db,
        redis=redis,
        response=response,
    )
    return success_response(message="Logged out successfully.")


@router.post(
    "/otp/send",
    response_model=SuccessResponse[None],
)
async def send_otp(
    payload: OtpSendRequest,
    db: DbSession,
    redis: RedisClient,
    email_sender: EmailSender,
) -> SuccessResponse[None]:
    """Send a 6-digit OTP for email verification or password reset."""
    lookup_kind, lookup_value = payload.resolve_lookup()
    await service.request_otp(
        lookup_kind=lookup_kind,
        lookup_value=lookup_value,
        purpose=payload.purpose,
        db=db,
        redis=redis,
        email_service=email_sender,
    )
    return success_response(
        message="If an eligible account exists, an OTP has been sent."
    )


@router.post(
    "/otp/verify",
    response_model=SuccessResponse[OtpVerifyData],
)
async def verify_otp(
    payload: OtpVerifyRequest,
    db: DbSession,
    redis: RedisClient,
) -> SuccessResponse[OtpVerifyData]:
    """Verify a 6-digit OTP to verify email or obtain a password reset token."""
    lookup_kind, lookup_value = payload.resolve_lookup()
    result = await service.verify_otp(
        lookup_kind=lookup_kind,
        lookup_value=lookup_value,
        purpose=payload.purpose,
        otp=payload.otp,
        db=db,
        redis=redis,
    )
    message = (
        "Email verified successfully."
        if payload.purpose == "verify_email"
        else "OTP verified. Use the reset token to set a new password."
    )
    return success_response(message=message, data=result)


@router.post(
    "/password/reset",
    response_model=SuccessResponse[None],
)
async def reset_password(
    payload: PasswordResetRequest,
    db: DbSession,
    redis: RedisClient,
) -> SuccessResponse[None]:
    """Reset password with a single-use reset token and revoke existing sessions."""
    await service.reset_password(
        reset_token=payload.reset_token,
        new_password=payload.new_password,
        db=db,
        redis=redis,
    )
    return success_response(message="Password reset successfully.")


@router.post(
    "/password/change",
    response_model=SuccessResponse[AccessTokenData],
)
async def change_password(
    payload: PasswordChangeRequest,
    current_user: CurrentUser,
    response: Response,
    db: DbSession,
    redis: RedisClient,
) -> SuccessResponse[AccessTokenData]:
    """Change password for authenticated user, revoking older sessions and rotating current."""
    tokens = await service.change_password(
        user=current_user,
        old_password=payload.old_password,
        new_password=payload.new_password,
        db=db,
        redis=redis,
        response=response,
    )
    return success_response(message="Password changed successfully.", data=tokens)


@router.patch(
    "/username",
    response_model=SuccessResponse[UsernameChangeData],
)
async def change_username(
    payload: UsernameChangeRequest,
    current_user: CurrentUser,
    db: DbSession,
) -> SuccessResponse[UsernameChangeData]:
    """Change username for authenticated user, subject to a 60-day cooldown."""
    updated = await service.change_username(
        user=current_user,
        new_username=payload.username,
        db=db,
    )
    assert updated.username_changed_at is not None
    return success_response(
        message="Username updated successfully.",
        data=UsernameChangeData(
            username=updated.username,
            username_changed_at=updated.username_changed_at,
        ),
    )
