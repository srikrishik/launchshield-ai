from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict


AUTHORIZATION_DECLARATION_VERSION = 1
AUTHORIZATION_DECLARATION_V1 = (
    "I confirm that I am authorized to request a security assessment of the "
    "website at {hostname} for project {project_name}. I understand that "
    "LaunchShield AI will send automated security assessment requests to "
    "this target, and I explicitly consent to this assessment."
)


def render_authorization_declaration_v1(
    *,
    hostname: str,
    project_name: str,
) -> str:
    return AUTHORIZATION_DECLARATION_V1.format(
        hostname=hostname,
        project_name=project_name,
    )


class AuthorizationGrantRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    verified_challenge_id: UUID
    declaration_version: Literal[1]
    declaration_accepted: Literal[True]


class AuthorizationResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    project_id: UUID
    target_id: UUID
    verified_challenge_id: UUID
    status: Literal["active", "expired", "revoked"]
    declaration_accepted: bool
    declaration_version: int
    declaration_text: str
    hostname: str
    accepted_at: datetime
    expires_at: datetime
    revoked_at: datetime | None
    created_at: datetime
