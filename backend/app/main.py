from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Literal, TypedDict

from fastapi import FastAPI

from app.core.config import get_settings
from app.db.session import dispose_engine
from app.auth.router import router as auth_router
from app.projects.router import router as projects_router
from app.targets.router import router as targets_router


class ApplicationInfo(TypedDict):
    name: str
    description: str
    status: Literal["running"]


class HealthStatus(TypedDict):
    status: Literal["healthy"]


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    try:
        yield
    finally:
        dispose_engine()


settings = get_settings()

app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    debug=settings.debug,
    lifespan=lifespan,
)
app.include_router(auth_router)
app.include_router(projects_router)
app.include_router(targets_router)


@app.get("/", tags=["application"])
def read_root() -> ApplicationInfo:
    return ApplicationInfo(
        name=settings.app_name,
        description="LaunchShield AI security assessment platform",
        status="running",
    )


@app.get("/health", tags=["application"])
def health_check() -> HealthStatus:
    return HealthStatus(status="healthy")
