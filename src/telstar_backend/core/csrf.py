import hashlib
import hmac
from typing import Annotated, Any
from urllib.parse import urlsplit

from fastapi import Depends, HTTPException, Request, Response, status

from telstar_backend.core.config import settings
from telstar_backend.core.database import DbSession
from telstar_backend.core.redis import RedisClient
from telstar_backend.core.token_version import (
    TokenAuthError,
    TokenRevocationInProgressError,
    verify_token,
)


def _extract_origin(url: str, *, allow_path: bool = False) -> str | None:
    """Normalize an HTTP(S) URL or Origin header to `scheme://netloc`."""
    parsed = urlsplit(url.strip())
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()
    if scheme not in {"http", "https"} or not netloc:
        return None
    if not allow_path and (parsed.path not in {"", "/"} or parsed.query or parsed.fragment):
        return None
    return f"{scheme}://{netloc}"


def _verify_request_origin(request: Request) -> None:
    """Validate Origin (or Referer fallback) against configured CORS_ORIGINS."""
    allowed_origins = {
        normalized
        for origin in settings.CORS_ORIGINS
        if (normalized := _extract_origin(origin)) is not None
    }
    self_origin = _extract_origin(f"{request.url.scheme}://{request.url.netloc}")
    if self_origin is not None:
        allowed_origins.add(self_origin)

    origin_header = request.headers.get("origin")
    if origin_header is not None:
        normalized_origin = _extract_origin(origin_header)
        if normalized_origin is None or normalized_origin not in allowed_origins:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Origin not allowed.",
            )
        return

    referer_header = request.headers.get("referer")
    if referer_header is not None:
        normalized_referer = _extract_origin(referer_header, allow_path=True)
        if normalized_referer is None or normalized_referer not in allowed_origins:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Referer not allowed.",
            )
        return

    if settings.CSRF_REQUIRE_ORIGIN:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Missing Origin or Referer header.",
        )


def generate_csrf_token(refresh_jti: str) -> str:
    """Compute a domain-separated HMAC-SHA256 CSRF token bound to a refresh JTI."""
    if not refresh_jti:
        raise ValueError("refresh_jti must be non-empty.")
    secret = (settings.CSRF_SECRET_KEY or settings.JWT_SECRET_KEY).encode("utf-8")
    message = f"csrf-v1:{refresh_jti}".encode()
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


def set_auth_cookies(
    response: Response,
    refresh_token: str,
    refresh_jti: str,
) -> str:
    """Set the HttpOnly refresh cookie and JS-readable JTI-bound CSRF cookie."""
    max_age = settings.REFRESH_TOKEN_EXPIRE_DAYS * 24 * 60 * 60
    csrf_token = generate_csrf_token(refresh_jti)
    secure = settings.is_cookie_secure

    # Keep refresh_token host-only (domain=None) and scoped to AUTH_PREFIX.
    response.set_cookie(
        key=settings.REFRESH_COOKIE_NAME,
        value=refresh_token,
        max_age=max_age,
        path=settings.REFRESH_COOKIE_PATH,
        domain=None,
        secure=secure,
        httponly=True,
        samesite=settings.COOKIE_SAMESITE,
    )
    # Scope csrf_token to `/` (and optional parent domain like `.telstar.live`) so the SPA can read it.
    response.set_cookie(
        key=settings.CSRF_COOKIE_NAME,
        value=csrf_token,
        max_age=max_age,
        path=settings.CSRF_COOKIE_PATH,
        domain=settings.CSRF_COOKIE_DOMAIN,
        secure=secure,
        httponly=False,
        samesite=settings.COOKIE_SAMESITE,
    )
    return csrf_token


def clear_auth_cookies(response: Response) -> None:
    """Delete the refresh and CSRF cookies using matching path/domain attributes."""
    secure = settings.is_cookie_secure
    response.delete_cookie(
        key=settings.REFRESH_COOKIE_NAME,
        path=settings.REFRESH_COOKIE_PATH,
        domain=None,
        secure=secure,
        httponly=True,
        samesite=settings.COOKIE_SAMESITE,
    )
    response.delete_cookie(
        key=settings.CSRF_COOKIE_NAME,
        path=settings.CSRF_COOKIE_PATH,
        domain=settings.CSRF_COOKIE_DOMAIN,
        secure=secure,
        httponly=False,
        samesite=settings.COOKIE_SAMESITE,
    )


async def require_verified_refresh_payload(
    request: Request,
    db: DbSession,
    redis: RedisClient,
) -> dict[str, Any]:
    """Verify Origin/Referer, double-submit CSRF, refresh cookie, and JTI-bound HMAC."""
    _verify_request_origin(request)

    csrf_cookie = request.cookies.get(settings.CSRF_COOKIE_NAME)
    csrf_header = request.headers.get(settings.CSRF_HEADER_NAME)
    if (
        not csrf_cookie
        or not csrf_header
        or not hmac.compare_digest(csrf_cookie, csrf_header)
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or missing CSRF token.",
        )

    refresh_token = request.cookies.get(settings.REFRESH_COOKIE_NAME)
    if not refresh_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing refresh token.",
        )

    try:
        payload = await verify_token(
            refresh_token,
            expected_type="refresh",
            db=db,
            redis=redis,
        )
    except TokenRevocationInProgressError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication state is updating; please retry.",
            headers={"Retry-After": "1"},
        ) from exc
    except TokenAuthError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
        ) from exc

    refresh_jti = payload.get("jti")
    if not isinstance(refresh_jti, str) or not refresh_jti:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token.",
        )

    expected_csrf = generate_csrf_token(refresh_jti)
    if not hmac.compare_digest(csrf_header, expected_csrf):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF token does not match session.",
        )

    return payload


VerifiedRefreshPayload = Annotated[dict[str, Any], Depends(require_verified_refresh_payload)]
