from functools import lru_cache

from cryptography.fernet import Fernet, InvalidToken

from telstar_backend.core.config import settings


class TokenDecryptionError(Exception):
    """Raised when a stored token can't be decrypted (wrong key or corrupted data)."""


@lru_cache
def _fernet() -> Fernet:
    if not settings.TOKEN_ENCRYPTION_KEY:
        raise RuntimeError("TOKEN_ENCRYPTION_KEY is not set.")
    return Fernet(settings.TOKEN_ENCRYPTION_KEY.encode())


def encrypt_token(value: str) -> str:
    return _fernet().encrypt(value.encode()).decode()


def decrypt_token(value: str) -> str:
    try:
        return _fernet().decrypt(value.encode()).decode()
    except InvalidToken as exc:
        raise TokenDecryptionError("Could not decrypt stored token.") from exc
