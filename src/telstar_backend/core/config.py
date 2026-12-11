from functools import lru_cache
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables and `.env`."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Application
    APP_NAME: str = "Telstar Backend"
    ENVIRONMENT: Literal["local", "staging", "production"] = "local"
    DEBUG: bool = False
    CORS_ORIGINS: list[str] = ["http://localhost:3000", "http://localhost:5173"]

    # Database
    DATABASE_URL: str

    # Redis
    REDIS_URL: str

    # JWT
    JWT_SECRET_KEY: str
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    TOKEN_VERSION_CACHE_TTL_SECONDS: int = 7 * 24 * 60 * 60
    TOKEN_REVOCATION_LOCK_TTL_SECONDS: int = 10
    TOKEN_REVOCATION_WAIT_TIMEOUT_SECONDS: float = 0.5

    # Auth Cookies & CSRF
    AUTH_PREFIX: str = "/api/v1/auth"
    REFRESH_COOKIE_NAME: str = "refresh_token"
    REFRESH_COOKIE_PATH: str = "/api/v1/auth"
    CSRF_COOKIE_NAME: str = "csrf_token"
    CSRF_COOKIE_PATH: str = "/"
    CSRF_COOKIE_DOMAIN: str | None = None
    CSRF_HEADER_NAME: str = "X-CSRF-Token"
    COOKIE_SAMESITE: Literal["lax", "strict", "none"] = "lax"
    COOKIE_SECURE: bool | None = None
    CSRF_REQUIRE_ORIGIN: bool = True
    CSRF_SECRET_KEY: str | None = None

    # OTP, Password Reset & Account Policies
    OTP_TTL_SECONDS: int = 300
    OTP_COOLDOWN_SECONDS: int = 60
    OTP_MAX_ATTEMPTS: int = 5
    PASSWORD_RESET_TOKEN_TTL_SECONDS: int = 900
    UNVERIFIED_USER_TTL_MINUTES: int = 60
    UNVERIFIED_CLEANUP_INTERVAL_SECONDS: int = 300
    USERNAME_CHANGE_COOLDOWN_DAYS: int = 60

    # SMTP (Resend)
    SMTP_HOST: str = "smtp.resend.com"
    SMTP_PORT: int = 587
    SMTP_USERNAME: str = "resend"
    SMTP_PASSWORD: str = ""
    SMTP_FROM_EMAIL: str = "noreply@mail.telstar.live"
    SMTP_FROM_NAME: str = "Telstar"
    SMTP_USE_TLS: bool = True
    SMTP_USE_SSL: bool = False
    SMTP_TIMEOUT_SECONDS: int = 10

    @property
    def is_cookie_secure(self) -> bool:
        """Return whether auth cookies require HTTPS."""
        if self.COOKIE_SECURE is not None:
            return self.COOKIE_SECURE
        return self.ENVIRONMENT != "local"


@lru_cache
def get_settings() -> Settings:
    """Return a cached Settings instance."""
    return Settings()


settings = get_settings()
