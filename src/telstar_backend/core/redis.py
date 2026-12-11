from typing import Annotated

from fastapi import Depends
from redis.asyncio import Redis

from telstar_backend.core.config import settings

redis_client: Redis = Redis.from_url(
    settings.REDIS_URL,
    decode_responses=True,
)


async def get_redis() -> Redis:
    """Return the shared async Redis client."""
    return redis_client


RedisClient = Annotated[Redis, Depends(get_redis)]
