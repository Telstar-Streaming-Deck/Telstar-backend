from pydantic import BaseModel, Field

from telstar_backend.auth.schemas import AccessTokenData


class OAuthExchangeRequest(BaseModel):
    code: str = Field(min_length=16, max_length=256)


class OAuthLoginData(AccessTokenData):

    username_required: bool
