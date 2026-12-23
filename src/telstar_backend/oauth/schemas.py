from datetime import datetime

from pydantic import BaseModel, Field

from telstar_backend.auth.schemas import AccessTokenData


class OAuthExchangeRequest(BaseModel):
    code: str = Field(min_length=16, max_length=256)


class OAuthLoginData(AccessTokenData):

    username_required: bool

class SocialAccountData(BaseModel):
    provider: str
    connected: bool
    provider_login: str | None = None
    email: str | None = None
    can_login: bool
    streaming_enabled: bool
    scopes: list[str] = []
    connected_at: datetime | None = None


class SocialAccountsData(BaseModel):
    has_password: bool
    accounts: list[SocialAccountData]
