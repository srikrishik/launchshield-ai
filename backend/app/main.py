"""FastAPI entry point for LaunchShield AI."""

import logging
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from .config import Settings
from .routes.health import router

logger = logging.getLogger("uvicorn.error.launchshield")
DEVELOPMENT_ORIGINS = ("http://127.0.0.1:5173", "http://localhost:5173")
APP_DESCRIPTION = "Backend foundation for LaunchShield AI, a pre-launch security auditing project."
INTERNAL_ERROR = {"detail": "Internal server error"}


@asynccontextmanager
async def lifespan(application: FastAPI) -> AsyncIterator[None]:
    logger.info(
        "LaunchShield API starting (version %s, environment %s)",
        application.version,
        application.state.settings.app_env,
    )
    yield


def create_app(settings: Settings | None = None) -> FastAPI:
    if settings is None:
        settings = Settings()

    application = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=APP_DESCRIPTION,
        lifespan=lifespan,
        responses={
            500: {
                "description": "Unexpected server error",
                "content": {"application/json": {"example": INTERNAL_ERROR}},
            }
        },
    )
    application.state.settings = settings
    application.include_router(router)

    @application.middleware("http")
    async def handle_unexpected_error(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        try:
            return await call_next(request)
        except Exception:
            logger.error("Unexpected error while handling an API request")
            return JSONResponse(status_code=500, content=INTERNAL_ERROR)

    allowed_origins = {str(settings.frontend_origin).removesuffix("/")}
    if settings.app_env == "development":
        allowed_origins.update(DEVELOPMENT_ORIGINS)

    application.add_middleware(
        CORSMiddleware,
        allow_origins=sorted(allowed_origins),
        allow_methods=["GET"],
    )
    return application


app = create_app()
