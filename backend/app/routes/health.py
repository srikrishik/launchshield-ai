"""Application information and process health endpoints."""

from typing import Literal

from fastapi import APIRouter, Request
from pydantic import BaseModel

from ..config import AppEnvironment, Settings

router = APIRouter()


class ApplicationInfo(BaseModel):
    name: str
    version: str
    description: str


class HealthResponse(BaseModel):
    status: Literal["ok"]
    service: str
    version: str
    environment: AppEnvironment


@router.get("/", summary="Application information")
async def application_info(request: Request) -> ApplicationInfo:
    """Return the application name, version, and description."""
    return ApplicationInfo(
        name=request.app.title,
        version=request.app.version,
        description=request.app.description,
    )


@router.get("/api/health", tags=["Health"], summary="Process availability")
async def health(request: Request) -> HealthResponse:
    """Report that the API process is responding."""
    settings: Settings = request.app.state.settings
    return HealthResponse(
        status="ok",
        service=settings.app_name,
        version=settings.app_version,
        environment=settings.app_env,
    )
