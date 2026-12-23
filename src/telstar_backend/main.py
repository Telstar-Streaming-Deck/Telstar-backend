import asyncio
import contextlib
import logging
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text

from telstar_backend.auth.router import router as auth_router
from telstar_backend.auth.service import cleanup_unverified_users
from telstar_backend.core.config import settings
from telstar_backend.core.database import AsyncSessionLocal, DbSession, engine
from telstar_backend.core.redis import RedisClient, redis_client
from telstar_backend.core.responses import register_exception_handlers
from telstar_backend.oauth.google import google_oauth_client
from telstar_backend.oauth.google_router import router as google_oauth_router
from telstar_backend.oauth.link_router import router as social_link_router
from telstar_backend.oauth.router import router as oauth_router
from telstar_backend.oauth.social_router import router as social_router
from telstar_backend.oauth.twitch import twitch_oauth_client

logger = logging.getLogger(__name__)


async def _unverified_user_cleanup_loop() -> None:
    """Periodically remove unverified accounts past the 1-hour verification window."""
    while True:
        try:
            async with AsyncSessionLocal() as db:
                deleted = await cleanup_unverified_users(db)
                if deleted:
                    logger.info("Removed %d expired unverified user account(s).", deleted)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Failed running unverified user cleanup job.")
        await asyncio.sleep(settings.UNVERIFIED_CLEANUP_INTERVAL_SECONDS)


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncGenerator[None]:
    """Verify database and Redis connectivity on startup and clean up on shutdown."""
    async with engine.connect() as conn:
        await conn.execute(text("SELECT 1"))
    await redis_client.ping()
    cleanup_task = asyncio.create_task(_unverified_user_cleanup_loop())
    try:
        yield
    finally:
        cleanup_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await cleanup_task
        await twitch_oauth_client.aclose()
        await google_oauth_client.aclose()
        await redis_client.aclose()
        await engine.dispose()


app = FastAPI(
    title=settings.APP_NAME,
    version="0.1.0",
    debug=settings.DEBUG,
    lifespan=lifespan,
)

register_exception_handlers(app)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router)
app.include_router(oauth_router)
app.include_router(google_oauth_router)
app.include_router(social_link_router)
app.include_router(social_router)


@app.get("/health", tags=["health"])
async def health_check(db: DbSession, redis: RedisClient) -> dict[str, str]:
    """Check API, PostgreSQL, and Redis health."""
    await db.execute(text("SELECT 1"))
    await redis.ping()
    return {"status": "ok", "database": "ok", "redis": "ok"}
