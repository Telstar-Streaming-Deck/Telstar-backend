from fastapi import APIRouter

from telstar_backend.core.database import DbSession
from telstar_backend.core.responses import SuccessResponse, success_response
from telstar_backend.core.token_version import CurrentUser
from telstar_backend.oauth import social_service
from telstar_backend.oauth.schemas import SocialAccountsData
from telstar_backend.oauth.twitch import TwitchOAuthClientDep

router = APIRouter(prefix="/api/v1/social", tags=["social"])


@router.get("", response_model=SuccessResponse[SocialAccountsData])
async def list_social_accounts(user: CurrentUser, db: DbSession) -> SuccessResponse[SocialAccountsData]:

    data = await social_service.list_social_accounts(user=user, db=db)
    return success_response(message="Connected accounts.", data=data)


@router.delete("/{provider}", response_model=SuccessResponse[None])
async def unlink_social_account(
    provider: str,
    user: CurrentUser,
    db: DbSession,
    twitch_client: TwitchOAuthClientDep,
) -> SuccessResponse[None]:

    await social_service.unlink_social_account(
        user=user, provider=provider, db=db, twitch_client=twitch_client
    )
    return success_response(message=f"{provider.capitalize()} disconnected.")

@router.delete("/{provider}/streaming", response_model=SuccessResponse[None])
async def revoke_streaming_access(
    provider: str,
    user: CurrentUser,
    db: DbSession,
    twitch_client: TwitchOAuthClientDep,
) -> SuccessResponse[None]:
    """Turn off streaming features for a provider but keep it as a login method."""
    await social_service.revoke_streaming_access(
        user=user, provider=provider, db=db, twitch_client=twitch_client
    )
    return success_response(message=f"{provider.capitalize()} streaming access removed.")
